# config.py
from pathlib import Path
from dataclasses import dataclass, field

@dataclass
class ServerConfig:
    # Сетевые настройки
    HOST: str = "0.0.0.0"
    WS_PORT: int = 8080          # WebSocket для сигналинга
    UDP_PORT: int = 5004         # UDP для аудиопотока
    WEB_PORT: int = 8000         # Веб-интерфейс администратора
    
    # Настройки аудио
    SAMPLE_RATE: int = 16000     # Должно совпадать с ESP32
    BITS_PER_SAMPLE: int = 16
    CHANNELS: int = 1            # Mono
    
    # RTP настройки
    RTP_HEADER_SIZE: int = 12
    MAX_PACKET_SIZE: int = 1500
    
    # Криптография
    PSK_KEYS: dict[str, bytes] = field(default_factory=lambda: {
        # ID устройства : 32-байтный PSK ключ (должны совпадать с ESP32)
        # Пример: "esp32-audio": b'\x01\x02...\x20'
        
        # Тестовый ключ для демонстрации (замените на свои!)
        "esp32-device-01": b'test_key_32_bytes_long_for_demo!',
    })
    
    # Хранение записей
    RECORDINGS_DIR: Path = field(default_factory=lambda: Path("recordings"))
    MAX_FILE_DURATION_MIN: int = 60  # Авто-ротация файла каждые 60 минут
    MAX_CONCURRENT_DEVICES: int = 10
    
    # Веб-интерфейс
    ADMIN_USER: str = "admin"
    ADMIN_PASS: str = "admin123"  # В продакшене используйте hash!
    
    def __post_init__(self):
        self.RECORDINGS_DIR.mkdir(exist_ok=True)

config = ServerConfig()
