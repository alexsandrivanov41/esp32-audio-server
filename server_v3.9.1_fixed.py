import pydub
import threading
import asyncio
import os

class AudioStreamer:
    def __init__(self):
        self.lock = threading.RLock()  # Use RLock for thread-safe access
        self.audio_segment = None

    def load_audio(self, file_path):
        try:
            self.audio_segment = pydub.AudioSegment.from_file(file_path)
        except Exception as e:
            print(f"Error loading audio: {e}")

    def apply_gain(self, gain):
        if self.audio_segment:
            self.audio_segment = self.audio_segment.apply_gain(gain)  # Fixed gain application

    async def stream_audio(self):
        with self.lock:  # Ensuring thread-safe access
            try:
                if self.audio_segment:
                    # Simulate audio streaming
                    print("Streaming audio...")
                    await asyncio.sleep(1)  # Simulate async operation
            except Exception as e:
                print(f"Error during streaming: {e}")

    def stop_audio(self):
        with self.lock:
            # Code to stop the audio stream
            pass

# Usage example
if __name__ == '__main__':
    audio_streamer = AudioStreamer()
    audio_streamer.load_audio('example.mp3')
    audio_streamer.apply_gain(10)
    loop = asyncio.get_event_loop()
    loop.run_until_complete(audio_streamer.stream_audio())
    audio_streamer.stop_audio()