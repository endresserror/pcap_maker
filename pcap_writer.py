import os
from typing import List
from scapy.all import Packet, wrpcap


class PcapWriter:
    def __init__(self):
        pass

    def write(self, packets: List[Packet], output_file: str):
        if not packets:
            raise ValueError("書き出すパケットがありません")

        if not output_file:
            raise ValueError("出力ファイル名が指定されていません")

        output_dir = os.path.dirname(output_file)
        if output_dir and not os.path.exists(output_dir):
            try:
                os.makedirs(output_dir, exist_ok=True)
            except Exception as e:
                raise ValueError(f"出力ディレクトリの作成に失敗しました: {e}")

        try:
            wrpcap(output_file, packets)
        except Exception as e:
            raise ValueError(f"pcapファイルの書き出しに失敗しました: {e}")

        if not os.path.exists(output_file):
            raise ValueError(f"pcapファイルの作成に失敗しました: {output_file}")

        file_size = os.path.getsize(output_file)
        if file_size == 0:
            raise ValueError(f"作成されたpcapファイルが空です: {output_file}")

    def append(self, packets: List[Packet], output_file: str):
        if not packets:
            raise ValueError("追記するパケットがありません")

        if not output_file:
            raise ValueError("出力ファイル名が指定されていません")

        try:
            wrpcap(output_file, packets, append=True)
        except Exception as e:
            raise ValueError(f"pcapファイルへの追記に失敗しました: {e}")

    def get_file_info(self, pcap_file: str) -> dict:
        if not os.path.exists(pcap_file):
            raise ValueError(f"pcapファイルが見つかりません: {pcap_file}")

        try:
            from scapy.all import rdpcap
            packets = rdpcap(pcap_file)

            return {
                'file_path': pcap_file,
                'file_size': os.path.getsize(pcap_file),
                'packet_count': len(packets),
                'first_packet_time': packets[0].time if packets else None,
                'last_packet_time': packets[-1].time if packets else None
            }
        except Exception as e:
            raise ValueError(f"pcapファイルの情報取得に失敗しました: {e}")

    def validate_pcap_file(self, pcap_file: str) -> bool:
        if not os.path.exists(pcap_file):
            return False

        try:
            from scapy.all import rdpcap
            packets = rdpcap(pcap_file)
            return len(packets) > 0
        except:
            return False