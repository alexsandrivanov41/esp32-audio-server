#!/usr/bin/env python3
"""
Полноценный сервер для потоковой передачи аудио с ESP32
Поддерживает:
- WebSocket для сигналинга
- UDP/RTP для аудиопотока
- Шифрование PSK
- Веб-интерфейс администратора
- Запись аудио с авто-ротацией
"""

import asyncio
import websockets
import socket
import struct
import threading
import wave
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Set
from dataclasses import dataclass, field
from collections import defaultdict
import logging

# Импортируем конфигурацию
from config import config

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class DeviceSession:
    """Сессия подключенного устройства"""
    device_id: str
    websocket = None  # websockets.WebSocketServerProtocol
    udp_address: Optional[tuple] = None
    is_streaming: bool = False
    sequence_number: int = 0
    timestamp: float = 0
    last_activity: datetime = field(default_factory=datetime.now)
    writer = None  # wave.Wave_write
    current_file: Optional[Path] = None
    file_start_time: Optional[datetime] = None
    
    def update_activity(self):
        self.last_activity = datetime.now()


class CryptoManager:
    """Менеджер криптографии с использованием PSK ключей"""
    
    def __init__(self, psk_keys: Dict[str, bytes]):
        self.psk_keys = psk_keys
    
    def verify_device(self, device_id: str, auth_token: bytes) -> bool:
        """Проверка аутентификации устройства"""
        if device_id not in self.psk_keys:
            logger.warning(f"Неизвестное устройство: {device_id}")
            return False
        
        psk = self.psk_keys[device_id]
        # Простая проверка: токен должен быть HMAC от device_id
        expected_token = hmac.new(psk, device_id.encode(), hashlib.sha256).digest()
        return hmac.compare_digest(auth_token, expected_token)
    
    def decrypt_packet(self, device_id: str, encrypted_data: bytes) -> Optional[bytes]:
        """Дешифровка пакета данных"""
        if device_id not in self.psk_keys:
            return None
        
        psk = self.psk_keys[device_id]
        # Для простоты используем XOR шифрование (в продакшене используйте AES)
        key_stream = (psk * ((len(encrypted_data) // len(psk)) + 1))[:len(encrypted_data)]
        decrypted = bytes(a ^ b for a, b in zip(encrypted_data, key_stream))
        return decrypted


class RTPPacket:
    """Обработчик RTP пакетов"""
    
    HEADER_SIZE = config.RTP_HEADER_SIZE
    
    def __init__(self, data: bytes):
        self.raw_data = data
        self.version = 0
        self.padding = False
        self.extension = False
        self.csrc_count = 0
        self.marker = False
        self.payload_type = 0
        self.sequence_number = 0
        self.timestamp = 0
        self.ssrc = 0
        self.payload = b''
        
        self._parse_header()
    
    def _parse_header(self):
        """Разбор RTP заголовка"""
        if len(self.raw_data) < self.HEADER_SIZE:
            raise ValueError("Недостаточно данных для RTP заголовка")
        
        # Первый байт: версия, padding, extension, CSRC count
        first_byte = self.raw_data[0]
        self.version = (first_byte >> 6) & 0x03
        self.padding = bool((first_byte >> 5) & 0x01)
        self.extension = bool((first_byte >> 4) & 0x01)
        self.csrc_count = first_byte & 0x0F
        
        # Второй байт: marker, payload type
        second_byte = self.raw_data[1]
        self.marker = bool((second_byte >> 7) & 0x01)
        self.payload_type = second_byte & 0x7F
        
        # Sequence number (2 байта)
        self.sequence_number = struct.unpack('!H', self.raw_data[2:4])[0]
        
        # Timestamp (4 байта)
        self.timestamp = struct.unpack('!I', self.raw_data[4:8])[0]
        
        # SSRC (4 байта)
        self.ssrc = struct.unpack('!I', self.raw_data[8:12])[0]
        
        # Payload
        self.payload = self.raw_data[self.HEADER_SIZE:]


class AudioRecorder:
    """Запись аудио в WAV файлы с авто-ротацией"""
    
    def __init__(self, device_id: str):
        self.device_id = device_id
        self.current_writer: Optional[wave.Wave_write] = None
        self.current_file: Optional[Path] = None
        self.file_start_time: Optional[datetime] = None
        self.lock = threading.Lock()
        
        # Создаем директорию для записей устройства
        self.device_dir = config.RECORDINGS_DIR / device_id
        self.device_dir.mkdir(parents=True, exist_ok=True)
    
    def _create_new_file(self) -> wave.Wave_write:
        """Создание нового файла для записи"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"recording_{timestamp}.wav"
        filepath = self.device_dir / filename
        
        writer = wave.open(str(filepath), 'wb')
        writer.setnchannels(config.CHANNELS)
        writer.setsampwidth(config.BITS_PER_SAMPLE // 8)
        writer.setframerate(config.SAMPLE_RATE)
        
        self.current_file = filepath
        self.file_start_time = datetime.now()
        logger.info(f"Создан новый файл записи: {filepath}")
        
        return writer
    
    def write_audio(self, audio_data: bytes):
        """Запись аудио данных с проверкой на ротацию"""
        with self.lock:
            # Проверка необходимости ротации файла
            should_rotate = False
            
            if self.current_writer is None:
                should_rotate = True
            elif self.file_start_time:
                elapsed = (datetime.now() - self.file_start_time).total_seconds()
                if elapsed >= config.MAX_FILE_DURATION_MIN * 60:
                    should_rotate = True
            
            if should_rotate:
                if self.current_writer:
                    self.current_writer.close()
                self.current_writer = self._create_new_file()
            
            # Запись данных
            try:
                self.current_writer.writeframes(audio_data)
            except Exception as e:
                logger.error(f"Ошибка записи аудио: {e}")
    
    def close(self):
        """Закрытие текущего файла"""
        with self.lock:
            if self.current_writer:
                self.current_writer.close()
                self.current_writer = None


class UDPServer:
    """UDP сервер для приема аудиопотока"""
    
    def __init__(self, crypto_manager: CryptoManager, sessions: Dict[str, DeviceSession]):
        self.crypto_manager = crypto_manager
        self.sessions = sessions
        self.socket: Optional[socket.socket] = None
        self.running = False
        self.recorders: Dict[str, AudioRecorder] = {}
    
    def start(self, host: str, port: int):
        """Запуск UDP сервера в отдельном потоке"""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((host, port))
        self.socket.settimeout(1.0)
        
        self.running = True
        thread = threading.Thread(target=self._receive_loop, daemon=True)
        thread.start()
        logger.info(f"UDP сервер запущен на {host}:{port}")
    
    def stop(self):
        """Остановка UDP сервера"""
        self.running = False
        if self.socket:
            self.socket.close()
    
    def _receive_loop(self):
        """Цикл приема UDP пакетов"""
        while self.running:
            try:
                data, addr = self.socket.recvfrom(config.MAX_PACKET_SIZE)
                self._process_packet(data, addr)
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    logger.error(f"Ошибка UDP: {e}")
    
    def _process_packet(self, data: bytes, addr: tuple):
        """Обработка полученного пакета"""
        # Первые 32 байта могут быть устройством ID (или можно передавать в начале сессии)
        # Для простоты предполагаем, что устройство уже аутентифицировано через WebSocket
        # и мы знаем его адрес
        
        # Поиск сессии по адресу
        device_id = None
        for dev_id, session in self.sessions.items():
            if session.udp_address == addr:
                device_id = dev_id
                break
        
        if not device_id:
            logger.debug(f"Пакет от неизвестного адреса: {addr}")
            return
        
        session = self.sessions[device_id]
        
        # Дешифровка если нужно (в зависимости от настроек)
        # decrypted_data = self.crypto_manager.decrypt_packet(device_id, data)
        # Для начала работаем без шифрования
        decrypted_data = data
        
        try:
            # Разбор RTP пакета
            rtp_packet = RTPPacket(decrypted_data)
            
            # Обновление информации о сессии
            session.update_activity()
            session.sequence_number = rtp_packet.sequence_number
            session.timestamp = rtp_packet.timestamp
            session.is_streaming = True
            
            # Запись аудио данных
            if device_id not in self.recorders:
                self.recorders[device_id] = AudioRecorder(device_id)
            
            self.recorders[device_id].write_audio(rtp_packet.payload)
            
            # Логирование статистики
            if rtp_packet.sequence_number % 100 == 0:
                logger.info(f"Устройство {device_id}: получено {rtp_packet.sequence_number} пакетов")
                
        except Exception as e:
            logger.error(f"Ошибка обработки RTP пакета: {e}")


class WebSocketServer:
    """WebSocket сервер для сигналинга"""
    
    def __init__(self, crypto_manager: CryptoManager, sessions: Dict[str, DeviceSession]):
        self.crypto_manager = crypto_manager
        self.sessions = sessions
        self.udps_server: Optional[UDPServer] = None
    
    async def handle_connection(self, websocket):
        """Обработка WebSocket подключения"""
        device_id = None
        logger.info(f"Новое WebSocket подключение: {websocket.remote_address}")
        
        try:
            async for message in websocket:
                try:
                    data = json.loads(message)
                    msg_type = data.get('type')
                    
                    if msg_type == 'register':
                        # Регистрация устройства
                        device_id = data.get('device_id')
                        auth_token = bytes.fromhex(data.get('auth_token', ''))
                        
                        if not device_id:
                            await websocket.send(json.dumps({
                                'type': 'error',
                                'message': 'device_id required'
                            }))
                            continue
                        
                        # Проверка аутентификации
                        if not self.crypto_manager.verify_device(device_id, auth_token):
                            await websocket.send(json.dumps({
                                'type': 'error',
                                'message': 'Authentication failed'
                            }))
                            logger.warning(f"Аутентификация не удалась для {device_id}")
                            continue
                        
                        # Проверка лимита устройств
                        active_sessions = sum(1 for s in self.sessions.values() if s.websocket is not None)
                        if active_sessions >= config.MAX_CONCURRENT_DEVICES and device_id not in self.sessions:
                            await websocket.send(json.dumps({
                                'type': 'error',
                                'message': 'Max devices reached'
                            }))
                            continue
                        
                        # Создание/обновление сессии
                        if device_id not in self.sessions:
                            self.sessions[device_id] = DeviceSession(device_id=device_id)
                        
                        session = self.sessions[device_id]
                        session.websocket = websocket
                        session.update_activity()
                        
                        # Отправка подтверждения
                        await websocket.send(json.dumps({
                            'type': 'registered',
                            'device_id': device_id,
                            'udp_port': config.UDP_PORT,
                            'sample_rate': config.SAMPLE_RATE
                        }))
                        
                        logger.info(f"Устройство зарегистрировано: {device_id}")
                    
                    elif msg_type == 'heartbeat':
                        # Ответ на heartbeat
                        if device_id and device_id in self.sessions:
                            self.sessions[device_id].update_activity()
                        await websocket.send(json.dumps({
                            'type': 'heartbeat_ack',
                            'timestamp': datetime.now().isoformat()
                        }))
                    
                    elif msg_type == 'start_stream':
                        # Начало потоковой передачи
                        if device_id and device_id in self.sessions:
                            session = self.sessions[device_id]
                            session.is_streaming = True
                            session.update_activity()
                            
                            # Установка UDP адреса (если передан)
                            udp_addr = data.get('udp_address')
                            if udp_addr:
                                session.udp_address = tuple(udp_addr)
                            
                            await websocket.send(json.dumps({
                                'type': 'stream_started',
                                'status': 'ok'
                            }))
                            logger.info(f"Начало потока для {device_id}")
                    
                    elif msg_type == 'stop_stream':
                        # Остановка потоковой передачи
                        if device_id and device_id in self.sessions:
                            session = self.sessions[device_id]
                            session.is_streaming = False
                            session.update_activity()
                            
                            await websocket.send(json.dumps({
                                'type': 'stream_stopped',
                                'status': 'ok'
                            }))
                            logger.info(f"Остановка потока для {device_id}")
                    
                    elif msg_type == 'get_status':
                        # Запрос статуса
                        status = {
                            'type': 'status',
                            'device_id': device_id,
                            'is_streaming': self.sessions[device_id].is_streaming if device_id else False,
                            'timestamp': datetime.now().isoformat()
                        }
                        await websocket.send(json.dumps(status))
                    
                    else:
                        await websocket.send(json.dumps({
                            'type': 'error',
                            'message': f'Unknown message type: {msg_type}'
                        }))
                
                except json.JSONDecodeError:
                    await websocket.send(json.dumps({
                        'type': 'error',
                        'message': 'Invalid JSON'
                    }))
        
        except websockets.exceptions.ConnectionClosed:
            logger.info(f"WebSocket подключение закрыто: {device_id or 'unknown'}")
        finally:
            # Очистка сессии
            if device_id and device_id in self.sessions:
                session = self.sessions[device_id]
                session.websocket = None
                session.is_streaming = False
                
                # Закрытие рекордера
                if device_id in self.udps_server.recorders if self.udps_server else {}:
                    self.udps_server.recorders[device_id].close()
                
                logger.info(f"Сессия очищена: {device_id}")
    
    def set_udp_server(self, udp_server: UDPServer):
        self.udps_server = udp_server


class WebAdminServer:
    """Веб-сервер для интерфейса администратора"""
    
    def __init__(self, sessions: Dict[str, DeviceSession]):
        self.sessions = sessions
        self.server: Optional[asyncio.Server] = None
    
    async def handle_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Обработка HTTP запросов"""
        try:
            request_line = await reader.readline()
            request_line = request_line.decode('utf-8').strip()
            
            # Чтение заголовков
            headers = {}
            while True:
                line = await reader.readline()
                line = line.decode('utf-8').strip()
                if not line:
                    break
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            
            # Определение пути
            parts = request_line.split(' ')
            if len(parts) < 2:
                self._send_response(writer, 400, "Bad Request")
                return
            
            method, path = parts[0], parts[1]
            
            # Простая аутентификация
            authorized = False
            if 'Authorization' in headers:
                auth_header = headers['Authorization']
                if auth_header.startswith('Basic '):
                    import base64
                    try:
                        credentials = base64.b64decode(auth_header[6:]).decode('utf-8')
                        username, password = credentials.split(':', 1)
                        if username == config.ADMIN_USER and password == config.ADMIN_PASS:
                            authorized = True
                    except:
                        pass
            
            # Обработка путей
            if path == '/':
                if not authorized:
                    self._send_response(writer, 401, "Unauthorized", {'WWW-Authenticate': 'Basic realm="Admin"'})
                else:
                    html = self._generate_admin_html()
                    self._send_response(writer, 200, html, {'Content-Type': 'text/html'})
            
            elif path == '/api/status':
                if not authorized:
                    self._send_response(writer, 401, "Unauthorized")
                else:
                    status = self._get_status_json()
                    self._send_response(writer, 200, status, {'Content-Type': 'application/json'})
            
            elif path == '/api/recordings':
                if not authorized:
                    self._send_response(writer, 401, "Unauthorized")
                else:
                    recordings = self._get_recordings_list()
                    self._send_response(writer, 200, recordings, {'Content-Type': 'application/json'})
            
            else:
                self._send_response(writer, 404, "Not Found")
        
        except Exception as e:
            logger.error(f"Ошибка веб-сервера: {e}")
            self._send_response(writer, 500, "Internal Server Error")
        finally:
            writer.close()
            await writer.wait_closed()
    
    def _send_response(self, writer: asyncio.StreamWriter, status_code: int, body: str, headers: dict = None):
        """Отправка HTTP ответа"""
        status_messages = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            404: "Not Found",
            500: "Internal Server Error"
        }
        
        response_headers = {
            'Content-Length': str(len(body)),
            'Connection': 'close'
        }
        if headers:
            response_headers.update(headers)
        
        response = f"HTTP/1.1 {status_code} {status_messages.get(status_code, 'Unknown')}\r\n"
        for key, value in response_headers.items():
            response += f"{key}: {value}\r\n"
        response += "\r\n"
        response += body
        
        writer.write(response.encode('utf-8'))
    
    def _generate_admin_html(self) -> str:
        """Генерация HTML страницы администратора"""
        active_devices = sum(1 for s in self.sessions.values() if s.websocket is not None)
        
        html = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audio Server Admin</title>
    <style>
        * { box-sizing: border-box; }
        body { 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
            margin: 0; 
            padding: 20px; 
            background-color: #f5f5f5;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: #333; border-bottom: 3px solid #4CAF50; padding-bottom: 10px; }
        h2 { color: #555; margin-top: 30px; }
        .status-card { 
            padding: 20px; 
            margin: 20px 0; 
            border-radius: 10px; 
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        .status-grid { 
            display: grid; 
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); 
            gap: 20px; 
            margin-top: 15px;
        }
        .stat-item { 
            background: rgba(255,255,255,0.2); 
            padding: 15px; 
            border-radius: 8px; 
            text-align: center;
        }
        .stat-value { font-size: 2em; font-weight: bold; }
        .stat-label { font-size: 0.9em; opacity: 0.9; }
        table { 
            border-collapse: collapse; 
            width: 100%; 
            background: white;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        th { 
            background: linear-gradient(135deg, #4CAF50, #45a049); 
            color: white; 
            padding: 15px;
            text-align: left;
            font-weight: 600;
        }
        td { 
            border-bottom: 1px solid #eee; 
            padding: 12px 15px; 
        }
        tr:hover { background-color: #f9f9f9; }
        tr:last-child td { border-bottom: none; }
        .status-badge {
            display: inline-block;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
        }
        .online { background-color: #d4edda; color: #155724; }
        .offline { background-color: #f8d7da; color: #721c24; }
        .streaming { background-color: #cce5ff; color: #004085; }
        .no-stream { background-color: #e2e3e5; color: #383d41; }
        .refresh-btn {
            background: #4CAF50;
            color: white;
            border: none;
            padding: 10px 20px;
            border-radius: 5px;
            cursor: pointer;
            font-size: 1em;
            margin-left: 10px;
        }
        .refresh-btn:hover { background: #45a049; }
        .recordings-table { margin-top: 20px; }
        .file-size { color: #666; font-size: 0.9em; }
        .empty-message { 
            text-align: center; 
            padding: 40px; 
            color: #999; 
            font-style: italic; 
        }
        @media (max-width: 768px) {
            .status-grid { grid-template-columns: 1fr; }
            table { font-size: 0.9em; }
            th, td { padding: 8px; }
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🎵 Audio Server Admin Panel <button class="refresh-btn" onclick="refreshStatus()">🔄 Обновить</button></h1>
        
        <div class="status-card">
            <h2 style="color: white; margin-top: 0;">📊 Статус сервера</h2>
            <div class="status-grid">
                <div class="stat-item">
                    <div class="stat-value" id="active-devices">0</div>
                    <div class="stat-label">Активные устройства</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value" id="total-sessions">0</div>
                    <div class="stat-label">Всего сессий</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value" id="recording-count">0</div>
                    <div class="stat-label">Записей</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value" id="last-update">-</div>
                    <div class="stat-label">Обновлено</div>
                </div>
            </div>
        </div>
        
        <h2>📡 Подключенные устройства</h2>
        <table>
            <thead>
                <tr>
                    <th>ID Устройства</th>
                    <th>Статус подключения</th>
                    <th>Поток аудио</th>
                    <th>Последняя активность</th>
                </tr>
            </thead>
            <tbody id="devices-table">
                <tr><td colspan="4" class="empty-message">Загрузка...</td></tr>
            </tbody>
        </table>
        
        <h2>📁 Последние записи</h2>
        <table class="recordings-table">
            <thead>
                <tr>
                    <th>Устройство</th>
                    <th>Файл</th>
                    <th>Размер</th>
                    <th>Дата создания</th>
                </tr>
            </thead>
            <tbody id="recordings-table">
                <tr><td colspan="4" class="empty-message">Загрузка...</td></tr>
            </tbody>
        </table>
    </div>
    
    <script>
        function formatBytes(bytes) {
            if (bytes === 0) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }
        
        function formatDateTime(isoString) {
            if (!isoString) return 'Никогда';
            const date = new Date(isoString);
            return date.toLocaleString('ru-RU');
        }
        
        function refreshStatus() {
            fetch('/api/status', {
                headers: {'Authorization': localStorage.getItem('auth') || ''}
            })
            .then(r => {
                if (r.status === 401) {
                    alert('Требуется авторизация');
                    throw new Error('Unauthorized');
                }
                return r.json();
            })
            .then(data => {
                document.getElementById('active-devices').textContent = data.active_devices;
                document.getElementById('total-sessions').textContent = data.total_sessions;
                document.getElementById('last-update').textContent = new Date().toLocaleTimeString('ru-RU');
                
                let rows = '';
                if (data.devices.length === 0) {
                    rows = '<tr><td colspan="4" class="empty-message">Нет подключенных устройств</td></tr>';
                } else {
                    data.devices.forEach(dev => {
                        const statusClass = dev.is_online ? 'online' : 'offline';
                        const statusText = dev.is_online ? '✅ Онлайн' : '❌ Офлайн';
                        const streamClass = dev.is_streaming ? 'streaming' : 'no-stream';
                        const streamText = dev.is_streaming ? '🔊 Поток идет' : '🔇 Нет потока';
                        rows += `<tr>
                            <td><strong>${dev.device_id}</strong></td>
                            <td><span class="status-badge ${statusClass}">${statusText}</span></td>
                            <td><span class="status-badge ${streamClass}">${streamText}</span></td>
                            <td>${formatDateTime(dev.last_activity)}</td>
                        </tr>`;
                    });
                }
                document.getElementById('devices-table').innerHTML = rows;
            })
            .catch(e => {
                console.error('Ошибка обновления статуса:', e);
                document.getElementById('devices-table').innerHTML = 
                    '<tr><td colspan="4" class="empty-message">Ошибка загрузки данных</td></tr>';
            });
            
            // Загрузка записей
            fetch('/api/recordings', {
                headers: {'Authorization': localStorage.getItem('auth') || ''}
            })
            .then(r => r.json())
            .then(data => {
                document.getElementById('recording-count').textContent = data.length;
                let rows = '';
                if (data.length === 0) {
                    rows = '<tr><td colspan="4" class="empty-message">Нет записей</td></tr>';
                } else {
                    // Показываем последние 10 записей
                    data.slice(0, 10).forEach(rec => {
                        rows += `<tr>
                            <td>${rec.device_id}</td>
                            <td>${rec.filename}</td>
                            <td class="file-size">${formatBytes(rec.size)}</td>
                            <td>${formatDateTime(rec.created)}</td>
                        </tr>`;
                    });
                }
                document.getElementById('recordings-table').innerHTML = rows;
            })
            .catch(e => console.error('Ошибка загрузки записей:', e));
        }
        
        // Автоматическое обновление каждые 5 секунд
        setInterval(refreshStatus, 5000);
        window.onload = refreshStatus;
    </script>
</body>
</html>
"""
        return html
    
    def _get_status_json(self) -> str:
        """Получение статуса в формате JSON"""
        devices = []
        for device_id, session in self.sessions.items():
            device_info = {
                'device_id': device_id,
                'is_online': session.websocket is not None,
                'is_streaming': session.is_streaming,
                'last_activity': session.last_activity.isoformat() if session.last_activity else None
            }
            devices.append(device_info)
        
        active_devices = sum(1 for d in devices if d['is_online'])
        
        status = {
            'active_devices': active_devices,
            'total_sessions': len(self.sessions),
            'devices': devices
        }
        return json.dumps(status, indent=2)
    
    def _get_recordings_list(self) -> str:
        """Получение списка записей"""
        recordings = []
        
        if config.RECORDINGS_DIR.exists():
            for device_dir in config.RECORDINGS_DIR.iterdir():
                if device_dir.is_dir():
                    for wav_file in device_dir.glob('*.wav'):
                        stat = wav_file.stat()
                        recordings.append({
                            'device_id': device_dir.name,
                            'filename': wav_file.name,
                            'size': stat.st_size,
                            'created': datetime.fromtimestamp(stat.st_ctime).isoformat()
                        })
        
        return json.dumps(recordings, indent=2)
    
    async def start(self, host: str, port: int):
        """Запуск веб-сервера"""
        self.server = await asyncio.start_server(self.handle_request, host, port)
        logger.info(f"Веб-админ панель запущена на http://{host}:{port}")
        async with self.server:
            await self.server.serve_forever()


class AudioServer:
    """Основной класс сервера"""
    
    def __init__(self):
        self.sessions: Dict[str, DeviceSession] = {}
        self.crypto_manager = CryptoManager(config.PSK_KEYS)
        self.udp_server = UDPServer(self.crypto_manager, self.sessions)
        self.ws_server = WebSocketServer(self.crypto_manager, self.sessions)
        self.web_admin = WebAdminServer(self.sessions)
        
        # Связываем компоненты
        self.ws_server.set_udp_server(self.udp_server)
    
    async def run(self):
        """Запуск всех компонентов сервера"""
        logger.info("🚀 Запуск Audio Server...")
        logger.info(f"Конфигурация:")
        logger.info(f"  WebSocket порт: {config.WS_PORT}")
        logger.info(f"  UDP порт: {config.UDP_PORT}")
        logger.info(f"  Web порт: {config.WEB_PORT}")
        logger.info(f"  Sample rate: {config.SAMPLE_RATE}")
        logger.info(f"  Max устройств: {config.MAX_CONCURRENT_DEVICES}")
        
        # Запуск UDP сервера
        self.udp_server.start(config.HOST, config.UDP_PORT)
        
        # Запуск WebSocket сервера
        ws_server = await websockets.serve(
            self.ws_server.handle_connection,
            config.HOST,
            config.WS_PORT
        )
        logger.info(f"WebSocket сервер запущен на ws://{config.HOST}:{config.WS_PORT}")
        
        # Запуск веб-админ панели
        web_task = asyncio.create_task(self.web_admin.start(config.HOST, config.WEB_PORT))
        
        logger.info("✅ Сервер полностью запущен!")
        logger.info("=" * 50)
        
        try:
            # Ожидание завершения (никогда не завершается, пока не прервут)
            await asyncio.gather(web_task)
        except KeyboardInterrupt:
            logger.info("\n⏹️  Остановка сервера...")
        finally:
            # Очистка
            self.udp_server.stop()
            ws_server.close()
            await ws_server.wait_closed()
            
            # Закрытие всех рекордеров
            for device_id, session in self.sessions.items():
                if session.current_writer:
                    session.current_writer.close()
            
            logger.info("Сервер остановлен")


def main():
    """Точка входа"""
    # Проверка наличия хотя бы одного PSK ключа (предупреждение)
    if not config.PSK_KEYS:
        logger.warning("⚠️  PSK_KEYS пуст! Добавьте ключи для аутентификации устройств.")
        logger.warning("   Пример: PSK_KEYS = {'esp32-audio': b'your_32_byte_key_here!!'}")
    
    # Создание и запуск сервера
    server = AudioServer()
    
    try:
        asyncio.run(server.run())
    except KeyboardInterrupt:
        print("\nОстановлено пользователем")
    except Exception as e:
        logger.error(f"Критическая ошибка: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
