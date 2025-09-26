import random
import time
from typing import Dict, Any, Optional, Tuple
from dataclasses import dataclass


@dataclass
class TcpSession:
    client_seq: int
    server_seq: int
    client_ack: int
    server_ack: int
    established: bool = False


@dataclass
class OSFingerprint:
    ip: str
    ttl: int
    window_size: int


class StateManager:
    def __init__(self, auto_fields_config: Dict[str, Any]):
        self.config = auto_fields_config

        self.tcp_sessions: Dict[Tuple[str, int, str, int], TcpSession] = {}

        self.ip_id_counters: Dict[str, int] = {}

        self.os_fingerprints: Dict[str, OSFingerprint] = {}

        self.last_packet_time: Optional[float] = None

        self._initialize_os_fingerprints()

    def _initialize_os_fingerprints(self):
        if 'os_fingerprint' in self.config:
            for fp_config in self.config['os_fingerprint']:
                ip = fp_config.get('ip')
                ttl = fp_config.get('ttl', 64)
                window_size = fp_config.get('window_size', 65535)

                if ip:
                    self.os_fingerprints[ip] = OSFingerprint(
                        ip=ip,
                        ttl=ttl,
                        window_size=window_size
                    )

    def get_tcp_session_state(self, src_ip: str, sport: int, dst_ip: str, dport: int, flags: str) -> Dict[str, int]:
        if not self.config.get('tcp_session_tracking', False):
            # TCP セッション追跡が無効の場合、ランダムな値を返す
            return {
                'seq': random.randint(1000000, 4000000000),
                'ack': random.randint(1000000, 4000000000) if 'A' in flags else 0
            }

        session_key = (src_ip, sport, dst_ip, dport)
        reverse_key = (dst_ip, dport, src_ip, sport)

        if session_key in self.tcp_sessions:
            session = self.tcp_sessions[session_key]
            is_client_to_server = True
        elif reverse_key in self.tcp_sessions:
            session = self.tcp_sessions[reverse_key]
            is_client_to_server = False
        else:
            session = self._create_new_session(flags)
            self.tcp_sessions[session_key] = session
            is_client_to_server = True

        return self._get_seq_ack_for_packet(session, flags, is_client_to_server)

    def _create_new_session(self, flags: str) -> TcpSession:
        client_seq = random.randint(1000000, 4000000000)
        server_seq = random.randint(1000000, 4000000000)

        if 'S' in flags and 'A' not in flags:  # SYN packet
            return TcpSession(
                client_seq=client_seq,
                server_seq=server_seq,
                client_ack=0,
                server_ack=client_seq + 1,
                established=False
            )
        else:
            return TcpSession(
                client_seq=client_seq,
                server_seq=server_seq,
                client_ack=server_seq + 1,
                server_ack=client_seq + 1,
                established=True
            )

    def _get_seq_ack_for_packet(self, session: TcpSession, flags: str, is_client_to_server: bool) -> Dict[str, int]:
        if is_client_to_server:
            seq = session.client_seq
            ack = session.client_ack if 'A' in flags else 0
        else:
            seq = session.server_seq
            ack = session.server_ack if 'A' in flags else 0

        # パケット送信後の状態更新
        self._update_session_state(session, flags, is_client_to_server)

        return {'seq': seq, 'ack': ack}

    def _update_session_state(self, session: TcpSession, flags: str, is_client_to_server: bool):
        payload_length = 0

        if 'S' in flags:  # SYN
            payload_length = 1
        elif 'F' in flags:  # FIN
            payload_length = 1

        if is_client_to_server:
            session.client_seq += payload_length
            if 'A' in flags:
                session.client_ack = session.server_seq
        else:
            session.server_seq += payload_length
            if 'A' in flags:
                session.server_ack = session.client_seq

        if not session.established and 'A' in flags and 'S' not in flags:
            session.established = True

    def get_ip_id(self, src_ip: str) -> int:
        if not self.config.get('ip_id_increment', False):
            return random.randint(0, 65535)

        if src_ip not in self.ip_id_counters:
            self.ip_id_counters[src_ip] = random.randint(1000, 60000)

        current_id = self.ip_id_counters[src_ip]
        self.ip_id_counters[src_ip] = (current_id + 1) % 65536

        return current_id

    def get_os_fingerprint(self, ip: str) -> Optional[OSFingerprint]:
        return self.os_fingerprints.get(ip)

    def get_delay_with_jitter(self, base_delay_ms: int) -> float:
        jitter_ms = self.config.get('delay_jitter_ms', 0)

        if jitter_ms > 0:
            jitter = random.uniform(-jitter_ms, jitter_ms)
            total_delay = max(0, base_delay_ms + jitter)
        else:
            total_delay = base_delay_ms

        return total_delay / 1000.0

    def update_packet_timing(self):
        current_time = time.time()
        self.last_packet_time = current_time

    def get_current_time(self) -> float:
        return time.time()

    def update_tcp_session_with_payload_length(self, src_ip: str, sport: int, dst_ip: str, dport: int, payload_length: int):
        if not self.config.get('tcp_session_tracking', False):
            return

        session_key = (src_ip, sport, dst_ip, dport)
        reverse_key = (dst_ip, dport, src_ip, sport)

        if session_key in self.tcp_sessions:
            session = self.tcp_sessions[session_key]
            session.client_seq += payload_length
        elif reverse_key in self.tcp_sessions:
            session = self.tcp_sessions[reverse_key]
            session.server_seq += payload_length