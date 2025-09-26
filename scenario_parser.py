import yaml
import re
import os
from typing import Dict, List, Any, Optional
from dataclasses import dataclass


@dataclass
class Scenario:
    config: Dict[str, Any]
    packets: List[Dict[str, Any]]


class ScenarioParser:
    def __init__(self):
        self.variables: Dict[str, str] = {}
        self.scenario_dir: str = ""

    def parse_file(self, file_path: str) -> Scenario:
        self.scenario_dir = os.path.dirname(os.path.abspath(file_path))

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f)
        except FileNotFoundError:
            raise ValueError(f"シナリオファイルが見つかりません: {file_path}")
        except yaml.YAMLError as e:
            raise ValueError(f"YAMLファイルの構文エラー: {e}")
        except Exception as e:
            raise ValueError(f"ファイルの読み込みエラー: {e}")

        return self._parse_data(data)

    def _parse_data(self, data: Dict[str, Any]) -> Scenario:
        if not isinstance(data, dict):
            raise ValueError("YAMLファイルのルートは辞書である必要があります")

        if 'config' not in data:
            raise ValueError("configセクションが見つかりません")
        if 'packets' not in data:
            raise ValueError("packetsセクションが見つかりません")

        config = self._parse_config(data['config'])

        self.variables = config.get('variables', {})

        packets = self._parse_packets(data['packets'])

        return Scenario(config=config, packets=packets)

    def _parse_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(config, dict):
            raise ValueError("configセクションは辞書である必要があります")

        if 'output_file' not in config:
            raise ValueError("config.output_fileが指定されていません")

        if 'variables' in config:
            if not isinstance(config['variables'], dict):
                raise ValueError("config.variablesは辞書である必要があります")

        if 'auto_fields' in config:
            self._validate_auto_fields(config['auto_fields'])

        return config

    def _validate_auto_fields(self, auto_fields: Dict[str, Any]):
        if not isinstance(auto_fields, dict):
            raise ValueError("config.auto_fieldsは辞書である必要があります")

        if 'os_fingerprint' in auto_fields:
            if not isinstance(auto_fields['os_fingerprint'], list):
                raise ValueError("config.auto_fields.os_fingerprintはリストである必要があります")

            for i, fp in enumerate(auto_fields['os_fingerprint']):
                if not isinstance(fp, dict):
                    raise ValueError(f"os_fingerprint[{i}]は辞書である必要があります")
                if 'ip' not in fp:
                    raise ValueError(f"os_fingerprint[{i}].ipが指定されていません")

    def _parse_packets(self, packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not isinstance(packets, list):
            raise ValueError("packetsセクションはリストである必要があります")

        parsed_packets = []
        for i, packet in enumerate(packets):
            try:
                if self._is_macro(packet):
                    expanded_packets = self._expand_macro(packet)
                    parsed_packets.extend(expanded_packets)
                else:
                    parsed_packet = self._parse_single_packet(packet)
                    parsed_packets.append(parsed_packet)
            except Exception as e:
                raise ValueError(f"パケット {i+1} の解析エラー: {e}")

        return parsed_packets

    def _is_macro(self, packet: Dict[str, Any]) -> bool:
        return 'tcp_handshake' in packet or 'tcp_teardown' in packet

    def _expand_macro(self, macro: Dict[str, Any]) -> List[Dict[str, Any]]:
        if 'tcp_handshake' in macro:
            return self._expand_tcp_handshake(macro['tcp_handshake'])
        elif 'tcp_teardown' in macro:
            return self._expand_tcp_teardown(macro['tcp_teardown'])
        else:
            raise ValueError(f"未知のマクロです: {list(macro.keys())}")

    def _expand_tcp_handshake(self, handshake: Dict[str, str]) -> List[Dict[str, Any]]:
        if 'client' not in handshake or 'server' not in handshake:
            raise ValueError("tcp_handshakeマクロにはclientとserverが必要です")

        client_ip, client_port = self._parse_address(handshake['client'])
        server_ip, server_port = self._parse_address(handshake['server'])

        return [
            {
                'description': 'TCP Handshake - SYN',
                'l3': f'IP(src="{client_ip}", dst="{server_ip}")',
                'l4': f'TCP(sport={client_port}, dport={server_port}, flags="S")',
                'delay_ms': 0
            },
            {
                'description': 'TCP Handshake - SYN/ACK',
                'l3': f'IP(src="{server_ip}", dst="{client_ip}")',
                'l4': f'TCP(sport={server_port}, dport={client_port}, flags="SA")',
                'delay_ms': 10
            },
            {
                'description': 'TCP Handshake - ACK',
                'l3': f'IP(src="{client_ip}", dst="{server_ip}")',
                'l4': f'TCP(sport={client_port}, dport={server_port}, flags="A")',
                'delay_ms': 5
            }
        ]

    def _expand_tcp_teardown(self, teardown: Dict[str, str]) -> List[Dict[str, Any]]:
        if 'client' not in teardown or 'server' not in teardown:
            raise ValueError("tcp_teardownマクロにはclientとserverが必要です")

        client_ip, client_port = self._parse_address(teardown['client'])
        server_ip, server_port = self._parse_address(teardown['server'])

        return [
            {
                'description': 'TCP Teardown - FIN',
                'l3': f'IP(src="{client_ip}", dst="{server_ip}")',
                'l4': f'TCP(sport={client_port}, dport={server_port}, flags="FA")',
                'delay_ms': 0
            },
            {
                'description': 'TCP Teardown - FIN/ACK',
                'l3': f'IP(src="{server_ip}", dst="{client_ip}")',
                'l4': f'TCP(sport={server_port}, dport={client_port}, flags="FA")',
                'delay_ms': 10
            },
            {
                'description': 'TCP Teardown - ACK',
                'l3': f'IP(src="{client_ip}", dst="{server_ip}")',
                'l4': f'TCP(sport={client_port}, dport={server_port}, flags="A")',
                'delay_ms': 5
            }
        ]

    def _parse_address(self, address: str) -> tuple[str, int]:
        address = self._expand_variables(address)

        if ':' not in address:
            raise ValueError(f"アドレス形式が正しくありません: {address}")

        ip, port_str = address.rsplit(':', 1)
        try:
            port = int(port_str)
        except ValueError:
            raise ValueError(f"ポート番号が正しくありません: {port_str}")

        return ip, port

    def _parse_single_packet(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(packet, dict):
            raise ValueError("パケット定義は辞書である必要があります")

        parsed_packet = self._expand_variables_in_dict(packet)

        if 'payload_from_file' in parsed_packet:
            file_path = parsed_packet['payload_from_file']
            if not os.path.isabs(file_path):
                file_path = os.path.join(self.scenario_dir, file_path)

            if not os.path.exists(file_path):
                raise ValueError(f"ペイロードファイルが見つかりません: {file_path}")

            parsed_packet['payload_from_file'] = file_path

        return parsed_packet

    def _expand_variables(self, text: str) -> str:
        if not isinstance(text, str):
            return text

        def replace_var(match):
            var_name = match.group(1)
            if var_name not in self.variables:
                raise ValueError(f"未定義の変数です: ${var_name}")
            return self.variables[var_name]

        return re.sub(r'\$\{(\w+)\}', replace_var, text)

    def _expand_variables_in_dict(self, data: Any) -> Any:
        if isinstance(data, dict):
            return {key: self._expand_variables_in_dict(value) for key, value in data.items()}
        elif isinstance(data, list):
            return [self._expand_variables_in_dict(item) for item in data]
        elif isinstance(data, str):
            return self._expand_variables(data)
        else:
            return data