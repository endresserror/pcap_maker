#!/usr/bin/env python3

import argparse
import sys
import os
from typing import List
from scapy.all import Packet

from scenario_parser import ScenarioParser
from state_manager import StateManager
from packet_builder import PacketBuilder
from pcap_writer import PcapWriter


def parse_arguments():
    parser = argparse.ArgumentParser(description="偽pcapファイル生成ツール")
    parser.add_argument("scenario_file", help="YAMLシナリオファイルのパス")
    parser.add_argument("-o", "--output", help="出力pcapファイルのパス（YAMLファイル内の設定を上書き）")
    parser.add_argument("-v", "--verbose", action="store_true", help="詳細な出力を表示")
    return parser.parse_args()


def main():
    try:
        args = parse_arguments()

        if not os.path.exists(args.scenario_file):
            print(f"エラー: シナリオファイルが見つかりません: {args.scenario_file}", file=sys.stderr)
            sys.exit(1)

        if args.verbose:
            print(f"シナリオファイルを読み込み中: {args.scenario_file}")

        parser = ScenarioParser()
        try:
            scenario = parser.parse_file(args.scenario_file)
        except Exception as e:
            print(f"エラー: シナリオファイルの解析に失敗しました: {e}", file=sys.stderr)
            sys.exit(1)

        output_file = args.output if args.output else scenario.config.get('output_file', 'output.pcap')

        if args.verbose:
            print(f"出力ファイル: {output_file}")
            print(f"パケット数: {len(scenario.packets)}")

        state_manager = StateManager(scenario.config.get('auto_fields', {}))

        packet_builder = PacketBuilder(state_manager, scenario.config.get('variables', {}))

        packets: List[Packet] = []
        for i, packet_def in enumerate(scenario.packets):
            try:
                if args.verbose:
                    desc = packet_def.get('description', f'Packet {i+1}')
                    print(f"パケット構築中: {desc}")

                packet = packet_builder.build_packet(packet_def)
                packets.append(packet)

            except Exception as e:
                print(f"エラー: パケット {i+1} の構築に失敗しました: {e}", file=sys.stderr)
                sys.exit(1)

        try:
            if args.verbose:
                print(f"pcapファイルを書き出し中: {output_file}")

            writer = PcapWriter()
            writer.write(packets, output_file)

        except Exception as e:
            print(f"エラー: pcapファイルの書き出しに失敗しました: {e}", file=sys.stderr)
            sys.exit(1)

        print(f"pcapファイルの生成が完了しました: {output_file}")
        print(f"生成されたパケット数: {len(packets)}")

    except KeyboardInterrupt:
        print("\n処理が中断されました", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"予期しないエラーが発生しました: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()