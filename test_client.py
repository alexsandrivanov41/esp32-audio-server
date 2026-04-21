#!/usr/bin/env python3
"""
Тестовый клиент для проверки сервера
Запускается отдельно от сервера для тестирования функциональности
"""

import asyncio
import json
import websockets
import socket
import struct
import time
import hmac
import hashlib

SERVER_HOST = 'localhost'
WS_PORT = 8080
UDP_PORT = 5004
DEVICE_ID = 'esp32-device-01'
PSK_KEY = b'test_key_32_bytes_long_for_demo!'


def generate_auth_token(device_id: str, psk: bytes) -> str:
    """Генерация токена аутентификации"""
    token = hmac.new(psk, device_id.encode(), hashlib.sha256).digest()
    return token.hex()


async def test_websocket_connection():
    """Тест WebSocket подключения и регистрации"""
    print('\n🧪 Тест 1: WebSocket подключение и регистрация')
    print('-' * 50)
    
    try:
        async with websockets.connect(f'ws://{SERVER_HOST}:{WS_PORT}') as ws:
            print('✅ WebSocket подключение успешно')
            
            # Регистрация устройства
            auth_token = generate_auth_token(DEVICE_ID, PSK_KEY)
            register_msg = {
                'type': 'register',
                'device_id': DEVICE_ID,
                'auth_token': auth_token
            }
            await ws.send(json.dumps(register_msg))
            response = await ws.recv()
            resp_data = json.loads(response)
            
            if resp_data.get('type') == 'registered':
                print(f'✅ Регистрация успешна: {resp_data}')
            else:
                print(f'❌ Ошибка регистрации: {resp_data}')
                return False
            
            # Тест heartbeat
            await ws.send(json.dumps({'type': 'heartbeat'}))
            response = await ws.recv()
            resp_data = json.loads(response)
            
            if resp_data.get('type') == 'heartbeat_ack':
                print(f'✅ Heartbeat успешен: {resp_data}')
            else:
                print(f'❌ Ошибка heartbeat: {resp_data}')
                return False
            
            # Запрос начала потока
            await ws.send(json.dumps({
                'type': 'start_stream',
                'udp_address': [SERVER_HOST, UDP_PORT]
            }))
            response = await ws.recv()
            resp_data = json.loads(response)
            
            if resp_data.get('type') == 'stream_started':
                print(f'✅ Поток запущен: {resp_data}')
            else:
                print(f'❌ Ошибка запуска потока: {resp_data}')
                return False
            
            return True
            
    except Exception as e:
        print(f'❌ Ошибка теста: {e}')
        return False


async def test_web_admin():
    """Тест веб-интерфейса администратора"""
    print('\n🧪 Тест 2: Веб-интерфейс администратора')
    print('-' * 50)
    
    try:
        import urllib.request
        import base64
        
        # Создание Basic Auth заголовка
        credentials = f'{DEVICE_ID.split("-")[0]}:{DEVICE_ID.split("-")[0]}123'
        credentials = base64.b64encode(credentials.encode()).decode()
        
        # Тест API status (без авторизации - должен вернуть 401)
        try:
            req = urllib.request.Request(f'http://{SERVER_HOST}:8000/api/status')
            with urllib.request.urlopen(req, timeout=5) as response:
                print(f'⚠️  API доступен без авторизации (статус: {response.status})')
        except urllib.error.HTTPError as e:
            if e.code == 401:
                print('✅ API требует авторизацию (ожидаемо)')
            else:
                print(f'❌ Неожиданный ответ: {e.code}')
        
        # Тест API status с авторизацией
        req = urllib.request.Request(f'http://{SERVER_HOST}:8000/api/status')
        req.add_header('Authorization', f'Basic {credentials}')
        
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                data = json.loads(response.read().decode())
                print(f'✅ API status доступен: {data}')
        except urllib.error.HTTPError as e:
            print(f'⚠️  API вернул статус: {e.code} (возможно сервер не запущен)')
        
        # Тест главной страницы
        req = urllib.request.Request(f'http://{SERVER_HOST}:8000/')
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                html = response.read().decode()
                if 'Audio Server Admin' in html:
                    print('✅ Веб-интерфейс доступен')
                else:
                    print('⚠️  Веб-интерфейс ответил, но контент неожиданный')
        except Exception as e:
            print(f'⚠️  Веб-интерфейс недоступен: {e}')
        
        return True
        
    except Exception as e:
        print(f'❌ Ошибка теста веб-интерфейса: {e}')
        return False


def test_rtp_packet():
    """Тест создания RTP пакета"""
    print('\n🧪 Тест 3: Создание RTP пакета')
    print('-' * 50)
    
    # Создание простого RTP пакета
    version = 2
    padding = 0
    extension = 0
    csrc_count = 0
    marker = 0
    payload_type = 96  # Динамический тип
    
    first_byte = (version << 6) | (padding << 5) | (extension << 4) | csrc_count
    second_byte = (marker << 7) | payload_type
    
    sequence_number = 12345
    timestamp = 67890
    ssrc = 0x12345678
    
    # Заголовок RTP
    header = struct.pack('!BBHII', first_byte, second_byte, sequence_number, timestamp, ssrc)
    
    # Payload (тестовые аудио данные)
    payload = b'\x00\x01\x02\x03\x04\x05\x06\x07' * 10  # 80 байт
    
    rtp_packet = header + payload
    
    print(f'✅ RTP пакет создан:')
    print(f'   Размер заголовка: {len(header)} байт')
    print(f'   Размер payload: {len(payload)} байт')
    print(f'   Общий размер: {len(rtp_packet)} байт')
    print(f'   Sequence number: {sequence_number}')
    print(f'   Timestamp: {timestamp}')
    
    return rtp_packet


def send_udp_audio(rtp_packet):
    """Отправка тестового UDP пакета"""
    print('\n🧪 Тест 4: Отправка UDP/RTP пакета')
    print('-' * 50)
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        
        server_addr = (SERVER_HOST, UDP_PORT)
        sock.sendto(rtp_packet, server_addr)
        
        print(f'✅ UDP пакет отправлен на {server_addr}')
        print(f'   Размер: {len(rtp_packet)} байт')
        
        sock.close()
        return True
        
    except Exception as e:
        print(f'❌ Ошибка отправки UDP: {e}')
        return False


async def main():
    """Основная функция тестирования"""
    print('=' * 60)
    print('🎵 Audio Server - Тестовый клиент')
    print('=' * 60)
    print(f'Сервер: {SERVER_HOST}')
    print(f'WebSocket порт: {WS_PORT}')
    print(f'UDP порт: {UDP_PORT}')
    print(f'Устройство: {DEVICE_ID}')
    print('=' * 60)
    
    # Тест 1: WebSocket
    ws_success = await test_websocket_connection()
    
    # Тест 2: Web Admin
    await test_web_admin()
    
    # Тест 3: RTP Packet
    rtp_packet = test_rtp_packet()
    
    # Тест 4: UDP отправка
    if ws_success:
        udp_success = send_udp_audio(rtp_packet)
    else:
        print('\n⏭️  Пропуск UDP теста (WebSocket не подключен)')
    
    print('\n' + '=' * 60)
    print('✅ Тестирование завершено!')
    print('=' * 60)
    print('\n📝 Примечание:')
    print('   Для полного тестирования убедитесь, что сервер запущен:')
    print('   python3 server.py')
    print()


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print('\n⏹️  Тест прерван пользователем')
    except Exception as e:
        print(f'\n❌ Критическая ошибка: {e}')
