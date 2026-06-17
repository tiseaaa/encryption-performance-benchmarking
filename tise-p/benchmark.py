
import time
import json
import csv
import os
import threading
import psutil
import statistics
from typing import Any, Dict, List, Tuple
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
try:
    from cryptography.hazmat.primitives.ciphers.aead import XChaCha20Poly1305 as _XChaCha20Poly1305
except ImportError:
    _XChaCha20Poly1305 = None
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import secrets


class BenchmarkResult:
    def __init__(self, algorithm: str, key_size: int, operation: str, 
                 input_size: int, execution_time: float, output_size: int,
                 cpu_percent: float, memory_mb: float):
        self.algorithm = algorithm
        self.key_size = key_size
        self.operation = operation
        self.input_size = input_size
        self.execution_time = execution_time
        self.output_size = output_size
        self.cpu_percent = cpu_percent
        self.memory_mb = memory_mb
    
    def to_dict(self) -> Dict:
        return {
            'algorithm': self.algorithm,
            'key_size': self.key_size,
            'operation': self.operation,
            'input_size': self.input_size,
            'execution_time_seconds': self.execution_time,
            'output_size': self.output_size,
            'cpu_percent': self.cpu_percent,
            'memory_mb': self.memory_mb
        }


class CryptoBenchmark:
   

    def __init__(self, iterations: int = 5):
        self.iterations = iterations
        self.results: List[BenchmarkResult] = []
        self.backend = default_backend()

    @staticmethod
    def _rotl32(x: int, n: int) -> int:
        return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))

    @classmethod
    def _quarter_round(cls, state: List[int], a: int, b: int, c: int, d: int) -> None:
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF
        state[d] ^= state[a]
        state[d] = cls._rotl32(state[d], 16)

        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] ^= state[c]
        state[b] = cls._rotl32(state[b], 12)

        state[a] = (state[a] + state[b]) & 0xFFFFFFFF
        state[d] ^= state[a]
        state[d] = cls._rotl32(state[d], 8)

        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] ^= state[c]
        state[b] = cls._rotl32(state[b], 7)

    @classmethod
    def _hchacha20(cls, key: bytes, nonce16: bytes) -> bytes:
        if len(key) != 32:
            raise ValueError("XChaCha20 requires a 32-byte key")
        if len(nonce16) != 16:
            raise ValueError("HChaCha20 requires a 16-byte nonce prefix")

        constants = b"expand 32-byte k"
        words = []
        for i in range(0, 16, 4):
            words.append(int.from_bytes(constants[i:i + 4], "little"))
        for i in range(0, 32, 4):
            words.append(int.from_bytes(key[i:i + 4], "little"))
        for i in range(0, 16, 4):
            words.append(int.from_bytes(nonce16[i:i + 4], "little"))

        state = words[:]
        for _ in range(10):
            cls._quarter_round(state, 0, 4, 8, 12)
            cls._quarter_round(state, 1, 5, 9, 13)
            cls._quarter_round(state, 2, 6, 10, 14)
            cls._quarter_round(state, 3, 7, 11, 15)
            cls._quarter_round(state, 0, 5, 10, 15)
            cls._quarter_round(state, 1, 6, 11, 12)
            cls._quarter_round(state, 2, 7, 8, 13)
            cls._quarter_round(state, 3, 4, 9, 14)

        out_words = [state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15]]
        return b"".join(w.to_bytes(4, "little") for w in out_words)

    @classmethod
    def _xchacha20poly1305_encrypt(cls, key: bytes, nonce24: bytes, data: bytes, aad: bytes | None) -> bytes:
        if len(nonce24) != 24:
            raise ValueError("XChaCha20-Poly1305 requires a 24-byte nonce")
        subkey = cls._hchacha20(key, nonce24[:16])
        subnonce = b"\x00\x00\x00\x00" + nonce24[16:]
        return ChaCha20Poly1305(subkey).encrypt(subnonce, data, aad)

    @classmethod
    def _xchacha20poly1305_decrypt(cls, key: bytes, nonce24: bytes, ciphertext: bytes, aad: bytes | None) -> bytes:
        if len(nonce24) != 24:
            raise ValueError("XChaCha20-Poly1305 requires a 24-byte nonce")
        subkey = cls._hchacha20(key, nonce24[:16])
        subnonce = b"\x00\x00\x00\x00" + nonce24[16:]
        return ChaCha20Poly1305(subkey).decrypt(subnonce, ciphertext, aad)
        
    def generate_test_data(self, size_bytes: int) -> bytes:
        return secrets.token_bytes(size_bytes)
    
    def load_file_data(self, file_path: str) -> Tuple[bytes, int, str]:
        
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Test file not found: {file_path}")
        
        with open(file_path, 'rb') as f:
            data = f.read()
        
        size_bytes = len(data)
        size_name = f"File: {os.path.basename(file_path)}"
        return data, size_bytes, size_name 
    
    def measure_resource_usage(self, func, *args, **kwargs) -> Tuple[float, float, float, Any]:
        
        process = psutil.Process(os.getpid())
        
        mem_before = process.memory_info().rss / 1024 / 1024 
        mem_peak = mem_before
        
    
        cpu_samples = []
        monitoring = True
        
        def monitor_resources():
            nonlocal mem_peak
            while monitoring:
                try:
                   
                    cpu_percent = process.cpu_percent(interval=None)
                    cpu_samples.append(cpu_percent)
                    
                    current_mem = process.memory_info().rss / 1024 / 1024  
                    if current_mem > mem_peak:
                        mem_peak = current_mem
                    
                    time.sleep(0.01)  
                except:
                    break
        
  
        monitor_thread = threading.Thread(target=monitor_resources, daemon=True)
        monitor_thread.start()
        
       
        start_time = time.perf_counter()
        result = func(*args, **kwargs)
        end_time = time.perf_counter()
        
     
        monitoring = False
        monitor_thread.join(timeout=0.1)
       
        mem_after = process.memory_info().rss / 1024 / 1024 
        
        execution_time = end_time - start_time
        
      
        if cpu_samples:
            cpu_usage = statistics.mean(cpu_samples)
        else:
            
            cpu_usage = process.cpu_percent(interval=0.1)
        
        
        memory_usage = max(mem_peak - mem_before, 0)
        
        return execution_time, cpu_usage, memory_usage, result
        
    
    def benchmark_aes_encryption(self, key_size: int, data: bytes, key: bytes = None) -> Tuple[float, float, float, bytes, bytes, bytes]:

        if key is None:
            key = secrets.token_bytes(key_size // 8)
        last_iv = None

        def encrypt():
            nonlocal last_iv
            last_iv = secrets.token_bytes(16)
            cipher = Cipher(algorithms.AES(key), modes.CBC(last_iv), backend=self.backend)
            encryptor = cipher.encryptor()
            pad_len = 16 - (len(data) % 16)
            padded_data = data + bytes([pad_len] * pad_len)
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            return ciphertext

        times = []
        cpu_usages = []
        mem_usages = []
        ciphertext = None

        for _ in range(self.iterations):
            exec_time, cpu, mem, ciphertext = self.measure_resource_usage(encrypt)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)

        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)

        return avg_time, avg_cpu, avg_mem, ciphertext, key, last_iv
    
    def benchmark_aes_decryption(self, key_size: int, ciphertext: bytes, key: bytes, iv: bytes) -> Tuple[float, float, float]:
        def decrypt():
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=self.backend)
            decryptor = cipher.decryptor()
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            pad_len = plaintext[-1]
            return plaintext[:-pad_len]
        
        times = []
        cpu_usages = []
        mem_usages = []
        
        for _ in range(self.iterations):
            exec_time, cpu, mem, _ = self.measure_resource_usage(decrypt)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)
        
        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)
        
        return avg_time, avg_cpu, avg_mem
    
    def benchmark_chacha20_encryption(self, data: bytes, key: bytes = None) -> Tuple[float, float, float, bytes, bytes, bytes]:
        if key is None:
            key = secrets.token_bytes(32)
        last_nonce = None

        def encrypt():
            nonlocal last_nonce
            last_nonce = secrets.token_bytes(12)
            return ChaCha20Poly1305(key).encrypt(last_nonce, data, None)

        times = []
        cpu_usages = []
        mem_usages = []
        ciphertext = None

        for _ in range(self.iterations):
            exec_time, cpu, mem, ciphertext = self.measure_resource_usage(encrypt)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)

        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)

        return avg_time, avg_cpu, avg_mem, ciphertext, key, last_nonce

    def benchmark_chacha20_decryption(self, ciphertext: bytes, key: bytes, nonce: bytes) -> Tuple[float, float, float]:
        def decrypt():
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, None)

        times = []
        cpu_usages = []
        mem_usages = []

        for _ in range(self.iterations):
            exec_time, cpu, mem, _ = self.measure_resource_usage(decrypt)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)

        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)

        return avg_time, avg_cpu, avg_mem

    def benchmark_xchacha20_encryption(self, data: bytes, key: bytes = None) -> Tuple[float, float, float, bytes, bytes, bytes]:
        if key is None:
            key = secrets.token_bytes(32)
        last_nonce = None

        def encrypt():
            nonlocal last_nonce
            last_nonce = secrets.token_bytes(24)
            if _XChaCha20Poly1305 is not None:
                return _XChaCha20Poly1305(key).encrypt(last_nonce, data, None)
            return self._xchacha20poly1305_encrypt(key, last_nonce, data, None)

        times = []
        cpu_usages = []
        mem_usages = []
        ciphertext = None

        for _ in range(self.iterations):
            exec_time, cpu, mem, ciphertext = self.measure_resource_usage(encrypt)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)

        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)

        return avg_time, avg_cpu, avg_mem, ciphertext, key, last_nonce

    def benchmark_xchacha20_decryption(self, ciphertext: bytes, key: bytes, nonce: bytes) -> Tuple[float, float, float]:
        def decrypt():
            if _XChaCha20Poly1305 is not None:
                return _XChaCha20Poly1305(key).decrypt(nonce, ciphertext, None)
            return self._xchacha20poly1305_decrypt(key, nonce, ciphertext, None)

        times = []
        cpu_usages = []
        mem_usages = []

        for _ in range(self.iterations):
            exec_time, cpu, mem, _ = self.measure_resource_usage(decrypt)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)

        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)

        return avg_time, avg_cpu, avg_mem
    
    def benchmark_key_generation(self, algorithm: str, key_size: int) -> Tuple[float, float, float, Any]:
        
        times = []
        cpu_usages = []
        mem_usages = []
        key = None
        
        if algorithm.startswith('AES'):
            def gen_key():
                return secrets.token_bytes(key_size // 8)
        elif algorithm == 'ChaCha20-Poly1305':
            def gen_key():
                return secrets.token_bytes(32)
        elif algorithm == 'XChaCha20-Poly1305':
            def gen_key():
                return secrets.token_bytes(32)
        else:
            raise ValueError(f"Unknown algorithm: {algorithm}")
        
        for _ in range(self.iterations):
            exec_time, cpu, mem, k = self.measure_resource_usage(gen_key)
            times.append(exec_time)
            cpu_usages.append(cpu)
            mem_usages.append(mem)
            if key is None:
                key = k
        
        avg_time = statistics.mean(times)
        avg_cpu = statistics.mean(cpu_usages)
        avg_mem = statistics.mean(mem_usages)
        
        return avg_time, avg_cpu, avg_mem, key
    
    def run_benchmarks(self, file_paths: List[str] = None):
       
        print("=" * 60)
        print("Cryptographic Algorithm Benchmark Suite")
        print("=" * 60)
        print(f"Iterations per test: {self.iterations}\n")
        
        test_cases = [] 
        if file_paths:
            for path in file_paths:
                try:
                    data, size_bytes, name = self.load_file_data(path)
                    test_cases.append((data, size_bytes, name))
                except Exception as e:
                    print(f"Warning: Could not load {path}: {e}")
        else:
        
            test_sizes = [
                (1024 * 1024, "1 MB"),
                (10 * 1024 * 1024, "10 MB"),
                (100 * 1024 * 1024, "100 MB")
            ]
            for size_bytes, size_name in test_sizes:
                test_cases.append((self.generate_test_data(size_bytes), size_bytes, size_name))
        
        print("Benchmarking AES-256")
        
        aes256_key = None
        
        for data, size_bytes, size_name in test_cases:
            print(f"\nTesting with {size_name} ({size_bytes:,} bytes)...")
            
            if aes256_key is None:
                print("  Key generation")
                kg_time, kg_cpu, kg_mem, aes256_key = self.benchmark_key_generation('AES-256', 256)
                self.results.append(BenchmarkResult(
                    'AES-256', 256, 'key_generation', 0,
                    kg_time, 0, kg_cpu, kg_mem
                ))
                print(f"    Time: {kg_time*1000:.3f} ms")
                print(f"    CPU: {kg_cpu:.2f}%, Memory: {kg_mem:.2f} MB")
            
           
            print("  Encryption")
            enc_time, enc_cpu, enc_mem, ciphertext, enc_key, enc_iv = self.benchmark_aes_encryption(256, data, aes256_key)
            self.results.append(BenchmarkResult(
                'AES-256', 256, 'encryption', size_bytes,
                enc_time, len(ciphertext), enc_cpu, enc_mem
            ))
            print(f"    Time: {enc_time*1000:.3f} ms, Output size: {len(ciphertext):,} bytes")
            print(f"    CPU: {enc_cpu:.2f}%, Memory: {enc_mem:.2f} MB")
            
           
            print("  Decryption")
            dec_time, dec_cpu, dec_mem = self.benchmark_aes_decryption(256, ciphertext, enc_key, enc_iv)
            self.results.append(BenchmarkResult(
                'AES-256', 256, 'decryption', size_bytes,
                dec_time, len(data), dec_cpu, dec_mem
            ))
            print(f"    Time: {dec_time*1000:.3f} ms")
            print(f"    CPU: {dec_cpu:.2f}%, Memory: {dec_mem:.2f} MB")
        
      
        print("Benchmarking XChaCha20-Poly1305")
      
        xchacha_key = None

        for data, size_bytes, size_name in test_cases:
            print(f"\nTesting with {size_name} ({size_bytes:,} bytes)...")

            if xchacha_key is None:
                print("  Key generation")
                kg_time, kg_cpu, kg_mem, xchacha_key = self.benchmark_key_generation('XChaCha20-Poly1305', 256)
                self.results.append(BenchmarkResult(
                    'XChaCha20-Poly1305', 256, 'key_generation', 0,
                    kg_time, 0, kg_cpu, kg_mem
                ))
                print(f"    Time: {kg_time*1000:.3f} ms")
                print(f"    CPU: {kg_cpu:.2f}%, Memory: {kg_mem:.2f} MB")
            
           
            print("  Encryption")
            enc_time, enc_cpu, enc_mem, ciphertext, enc_key, enc_nonce = self.benchmark_xchacha20_encryption(data, xchacha_key)
            self.results.append(BenchmarkResult(
                'XChaCha20-Poly1305', 256, 'encryption', size_bytes,
                enc_time, len(ciphertext), enc_cpu, enc_mem
            ))
            print(f"    Time: {enc_time*1000:.3f} ms, Output size: {len(ciphertext):,} bytes")
            print(f"    CPU: {enc_cpu:.2f}%, Memory: {enc_mem:.2f} MB")
            
          
            print("  Decryption")
            dec_time, dec_cpu, dec_mem = self.benchmark_xchacha20_decryption(ciphertext, enc_key, enc_nonce)
            self.results.append(BenchmarkResult(
                'XChaCha20-Poly1305', 256, 'decryption', size_bytes,
                dec_time, len(data), dec_cpu, dec_mem
            ))
            print(f"    Time: {dec_time*1000:.3f} ms")
            print(f"    CPU: {dec_cpu:.2f}%, Memory: {dec_mem:.2f} MB")
        
        

        print("Benchmarking ChaCha20-Poly1305")

        chacha_key = None

        for data, size_bytes, size_name in test_cases:
            print(f"\nTesting with {size_name} ({size_bytes:,} bytes)...")

            if chacha_key is None:
                print("  Key generation")
                kg_time, kg_cpu, kg_mem, chacha_key = self.benchmark_key_generation('ChaCha20-Poly1305', 256)
                self.results.append(BenchmarkResult(
                    'ChaCha20-Poly1305', 256, 'key_generation', 0,
                    kg_time, 0, kg_cpu, kg_mem
                ))
                print(f"    Time: {kg_time*1000:.3f} ms")
                print(f"    CPU: {kg_cpu:.2f}%, Memory: {kg_mem:.2f} MB")

            print("  Encryption")
            enc_time, enc_cpu, enc_mem, ciphertext, enc_key, enc_nonce = self.benchmark_chacha20_encryption(data, chacha_key)
            self.results.append(BenchmarkResult(
                'ChaCha20-Poly1305', 256, 'encryption', size_bytes,
                enc_time, len(ciphertext), enc_cpu, enc_mem
            ))
            print(f"    Time: {enc_time*1000:.3f} ms, Output size: {len(ciphertext):,} bytes")
            print(f"    CPU: {enc_cpu:.2f}%, Memory: {enc_mem:.2f} MB")

            print("  Decryption")
            dec_time, dec_cpu, dec_mem = self.benchmark_chacha20_decryption(ciphertext, enc_key, enc_nonce)
            self.results.append(BenchmarkResult(
                'ChaCha20-Poly1305', 256, 'decryption', size_bytes,
                dec_time, len(data), dec_cpu, dec_mem
            ))
            print(f"    Time: {dec_time*1000:.3f} ms")
            print(f"    CPU: {dec_cpu:.2f}%, Memory: {dec_mem:.2f} MB")
    
    def save_results_csv(self, filename: str = 'results/benchmark_results.csv'):
       
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'algorithm', 'key_size', 'operation', 'input_size',
                'execution_time_seconds', 'output_size', 'cpu_percent', 'memory_mb'
            ])
            writer.writeheader()
            for result in self.results:
                writer.writerow(result.to_dict())
        
        print(f"\nResults saved to {filename}")

    def save_results_json(self, filename: str = 'results/benchmark_results.json'):
        import datetime
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        payload = {
            'metadata': {
                'iterations_per_test': self.iterations,
                'test_timestamp': datetime.datetime.now().isoformat(),
            },
            'results': [r.to_dict() for r in self.results],
        }
        with open(filename, 'w') as f:
            json.dump(payload, f, indent=2)
        print(f"Results saved to {filename}")

    def print_summary(self):
        algo_names = ['AES-256', 'XChaCha20-Poly1305', 'ChaCha20-Poly1305']
        operations = ['key_generation', 'encryption', 'decryption']

        for algo in algo_names:
            print(f"\n{algo}:")

            for op in operations:
                algo_results = [r for r in self.results if r.algorithm == algo and r.operation == op]
                if not algo_results:
                    continue

                if op == 'key_generation':
                    result = algo_results[0]
                    print(f"  {op.capitalize()}:")
                    print(f"    Time: {result.execution_time*1000:.3f} ms")
                    print(f"    CPU: {result.cpu_percent:.2f}%")
                    print(f"    Memory: {result.memory_mb:.2f} MB")
                else:
                    print(f"  {op.capitalize()}:")
                    for r in algo_results:
                        throughput = (r.input_size / r.execution_time) / (1024 * 1024) if r.execution_time > 0 else 0
                        size_name = f"{r.input_size / 1024:.1f} KB" if r.input_size < 1024*1024 else f"{r.input_size / (1024*1024):.1f} MB"
                        print(f"    Input Size: {size_name} ({r.input_size:,} bytes):")
                        print(f"      Time: {r.execution_time*1000:.3f} ms")
                        print(f"      Throughput: {throughput:.2f} MB/s")
                        print(f"      Output size: {r.output_size:,} bytes")
                        print(f"      CPU: {r.cpu_percent:.2f}%")
                        print(f"      Memory: {r.memory_mb:.2f} MB")
        

def main():

    benchmark = CryptoBenchmark(iterations=5)
    
    
    test_files = []
    
    benchmark.run_benchmarks(file_paths=test_files if test_files else None)
    benchmark.print_summary()
    benchmark.save_results_csv()
    benchmark.save_results_json()
    
if __name__ == '__main__':
    main()

