import re
import time
from typing import Dict, Any, Optional
from scapy.all import Packet, Ether, IP, TCP, UDP, DNS, ICMP, Raw
from scapy.layers.inet import TCP as ScapyTCP, IP as ScapyIP

from state_manager import StateManager


class PacketBuilder:
    def __init__(self, state_manager: StateManager, variables: Dict[str, str]):
        self.state_manager = state_manager
        self.variables = variables
        self.accumulated_delay = 0.0

    def build_packet(self, packet_def: Dict[str, Any]) -> Packet:
        packet = None
        layers = []

        delay_ms = packet_def.get('delay_ms', 0)
        if delay_ms > 0:
            actual_delay = self.state_manager.get_delay_with_jitter(delay_ms)
            self.accumulated_delay += actual_delay
            time.sleep(actual_delay)

        l2_layer = self._build_layer(packet_def.get('l2'), 'l2')
        l3_layer = self._build_layer(packet_def.get('l3'), 'l3')
        l4_layer = self._build_layer(packet_def.get('l4'), 'l4')
        app_layer = self._build_layer(packet_def.get('app'), 'app')

        if l2_layer:
            packet = l2_layer
            layers.append(l2_layer)

        if l3_layer:
            if packet:
                packet = packet / l3_layer
            else:
                packet = l3_layer
            layers.append(l3_layer)

        if l4_layer:
            l4_layer = self._apply_auto_fields(l4_layer, l3_layer)

            if packet:
                packet = packet / l4_layer
            else:
                packet = l4_layer
            layers.append(l4_layer)

        if app_layer:
            if packet:
                packet = packet / app_layer
            else:
                packet = app_layer
            layers.append(app_layer)

        payload = self._build_payload(packet_def)
        if payload:
            if packet:
                packet = packet / Raw(load=payload)
            else:
                packet = Raw(load=payload)

        if not packet:
            raise ValueError("パケットを構築できませんでした。少なくとも1つのレイヤーが必要です。")

        packet = self._finalize_packet(packet, layers)

        return packet

    def _build_layer(self, layer_def: Optional[str], layer_type: str) -> Optional[Packet]:
        if not layer_def:
            return None

        try:
            allowed_globals = {
                'Ether': Ether,
                'IP': IP,
                'TCP': TCP,
                'UDP': UDP,
                'DNS': DNS,
                'ICMP': ICMP,
                'Raw': Raw,
                'DNSQR': getattr(__import__('scapy.layers.dns', fromlist=['DNSQR']), 'DNSQR', None),
                'DNSRR': getattr(__import__('scapy.layers.dns', fromlist=['DNSRR']), 'DNSRR', None)
            }

            expanded_def = self._expand_variables_in_layer_def(layer_def)

            return eval(expanded_def, {"__builtins__": {}}, allowed_globals)

        except Exception as e:
            raise ValueError(f"{layer_type}レイヤーの構築エラー: {e}")

    def _expand_variables_in_layer_def(self, layer_def: str) -> str:
        # ${VARIABLE} 形式の変数を展開
        def replace_var(match):
            var_name = match.group(1)
            if var_name in self.variables:
                return self.variables[var_name]
            else:
                raise ValueError(f"未定義の変数です: ${var_name}")

        return re.sub(r'\$\{(\w+)\}', replace_var, layer_def)

    def _apply_auto_fields(self, l4_layer: Packet, l3_layer: Optional[Packet]) -> Packet:
        if not l3_layer or not isinstance(l4_layer, ScapyTCP):
            return l4_layer

        if not isinstance(l3_layer, ScapyIP):
            return l4_layer

        src_ip = l3_layer.src
        dst_ip = l3_layer.dst
        sport = l4_layer.sport
        dport = l4_layer.dport
        flags = l4_layer.flags if hasattr(l4_layer, 'flags') else 'A'

        tcp_state = self.state_manager.get_tcp_session_state(src_ip, sport, dst_ip, dport, str(flags))

        if not hasattr(l4_layer, 'seq') or l4_layer.seq == 0:
            l4_layer.seq = tcp_state['seq']

        if not hasattr(l4_layer, 'ack') or l4_layer.ack == 0:
            l4_layer.ack = tcp_state['ack']

        os_fp = self.state_manager.get_os_fingerprint(src_ip)
        if os_fp:
            if not hasattr(l4_layer, 'window') or l4_layer.window == 8192:  # デフォルト値の場合
                l4_layer.window = os_fp.window_size

        return l4_layer

    def _finalize_packet(self, packet: Packet, layers: list) -> Packet:
        ip_layer = None
        for layer in layers:
            if isinstance(layer, ScapyIP):
                ip_layer = layer
                break

        if ip_layer:
            if not hasattr(ip_layer, 'id') or ip_layer.id == 1:  # デフォルト値の場合
                ip_layer.id = self.state_manager.get_ip_id(ip_layer.src)

            # OS フィンガープリンティングのTTL適用
            os_fp = self.state_manager.get_os_fingerprint(ip_layer.src)
            if os_fp:
                if not hasattr(ip_layer, 'ttl') or ip_layer.ttl == 64:  # デフォルト値の場合
                    ip_layer.ttl = os_fp.ttl

        return packet

    def _build_payload(self, packet_def: Dict[str, Any]) -> Optional[bytes]:
        payload_parts = []

        if 'payload' in packet_def:
            text_payload = packet_def['payload']
            text_payload = text_payload.replace('\\r\\n', '\r\n')
            text_payload = text_payload.replace('\\n', '\n')
            text_payload = text_payload.replace('\\r', '\r')
            text_payload = text_payload.replace('\\t', '\t')
            payload_parts.append(text_payload.encode('utf-8'))

        if 'payload_from_file' in packet_def:
            file_path = packet_def['payload_from_file']
            try:
                with open(file_path, 'rb') as f:
                    binary_payload = f.read()
                payload_parts.append(binary_payload)
            except Exception as e:
                raise ValueError(f"ペイロードファイルの読み込みエラー: {e}")

        if payload_parts:
            combined_payload = b''.join(payload_parts)

            if len(combined_payload) > 0:
                self._update_tcp_session_with_payload(packet_def, len(combined_payload))

            return combined_payload

        return None

    def _update_tcp_session_with_payload(self, packet_def: Dict[str, Any], payload_length: int):
        l3_def = packet_def.get('l3')
        l4_def = packet_def.get('l4')

        if not l3_def or not l4_def:
            return

        try:
            src_ip = self._extract_field_from_layer_def(l3_def, 'src')
            dst_ip = self._extract_field_from_layer_def(l3_def, 'dst')
            sport = int(self._extract_field_from_layer_def(l4_def, 'sport'))
            dport = int(self._extract_field_from_layer_def(l4_def, 'dport'))

            self.state_manager.update_tcp_session_with_payload_length(
                src_ip, sport, dst_ip, dport, payload_length
            )
        except:
            pass

    def _extract_field_from_layer_def(self, layer_def: str, field_name: str) -> str:
        expanded_def = self._expand_variables_in_layer_def(layer_def)
        pattern = f'{field_name}=[\"\']?([^,\\)\"\']+)[\"\']?'
        match = re.search(pattern, expanded_def)
        if match:
            return match.group(1).strip('"\'')
        raise ValueError(f"フィールド {field_name} が見つかりません")