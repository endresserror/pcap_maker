# PCAP Maker - ネットワークパケット生成ツール

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](https://github.com/your-repo)

YAMLシナリオ定義からリアルなPCAPファイルを生成する強力で柔軟なツールです。CTFチャレンジ作成、ネットワークセキュリティトレーニング、フォレンジック分析の教育に最適です。

## 機能

- **シナリオベース生成**: シンプルなYAMLファイルでネットワークトラフィックパターンを定義
- **自動状態管理**: TCPセッション追跡、シーケンス番号、確認応答の自動管理
- **マルチプロトコル対応**: TCP、UDP、ICMP、DNS、HTTP等に対応
- **ファイルペイロード対応**: パケットにバイナリファイルやテキストデータを埋め込み
- **GUI インターフェース**: 使いやすいグラフィカルインターフェース
- **CLI サポート**: 自動化とスクリプト対応のコマンドラインインターフェース
- **OSフィンガープリント**: 異なるOS（Linux、Windows等）をシミュレート
- **リアルタイム生成**: リアルなタイミングとジッターでパケット生成

## クイックスタート

### インストール

```bash
# リポジトリをクローン
git clone <repository-url>
cd pcap_maker

# 仮想環境を作成
python3 -m venv venv
source venv/bin/activate

# 依存関係をインストール
pip install -r requirements.txt
```

### GUI の使用（推奨）

```bash
# GUI を起動
./run_gui.sh

# または手動で:
source venv/bin/activate
python gui.py
```

### コマンドラインの使用

```bash
# シナリオファイルからPCAP生成
source venv/bin/activate
python main.py test_scenarios/basic_test.yaml -v

# カスタム出力ファイルを指定
python main.py scenario.yaml -o custom_output.pcap
```

## 概要

本ツールは、CTF (Capture The Flag) の問題作成やネットワーク分析の学習・訓練を目的として、シナリオに基づいたpcapファイルを生成するツールです。

## 目的

- **CTF問題作成の効率化**: フォレンジックやネットワークカテゴリの問題で必要となる、特定の情報（フラグなど）が埋め込まれたpcapファイルを容易に作成する。
- **リアルなトラフィックの再現**: TCPセッションやOS固有の挙動など、専門家が分析しても矛盾の少ない、現実に即したネットワークトラフィックをシミュレートする。
- **学習教材の作成**: 特定の攻撃手法（例: スキャン、SQLインジェクション）やプロトコルの通信シーケンスを再現したpcapファイルを生成し、教育・学習用途で活用する。

## 主要機能

- **シナリオベースの生成**: YAML形式の設定ファイルにパケットのシーケンス（シナリオ）を記述することで、一連の通信フローを生成する。
- **ペイロードの柔軟な設定**: テキストデータに加え、画像や実行ファイルなどの外部バイナリファイルをペイロードとしてパケットに含めることができる。
- **ステートフルな自動補完**: TCPのシーケンス番号/ACK番号やIP IDなどをツールが自動追跡・計算し、手動設定の煩雑さを解消すると共に、パケットの連続性を保証する。
- **OSフィンガープリンティング対応**: TTLやTCPウィンドウサイズを定義することで、特定のOS（Linux, Windowsなど）からの通信であるかのように偽装する。

## システムアーキテクチャ

### 使用技術

- **プログラミング言語**: Python 3.x
- **主要ライブラリ**:
  - Scapy: パケットの構築、操作、書き出しを行うコアライブラリ。
  - PyYAML: シナリオ定義ファイル（YAML）の解析ライブラリ。

### モジュール構成

- **main.py**: コマンドライン用エントリーポイント。引数処理と全体フロー制御
- **gui.py**: 対話的なPCAP生成のためのグラフィカルユーザーインターフェース
- **scenario_parser.py**: 変数展開サポート付きYAMLファイルローダーとバリデータ
- **state_manager.py**: TCPセッション状態追跡（SEQ/ACK番号）とIP IDカウンター
- **packet_builder.py**: シナリオ定義に基づくScapyを使用したパケットオブジェクト構築
- **pcap_writer.py**: 生成されたパケットリストを出力するPCAPファイルライター

## GUIの使用方法

### インターフェース概要

GUIは以下のコンポーネントを持つクリーンなレトロスタイルのインターフェースを提供します：

- **シナリオファイル選択**: YAMLシナリオファイルの参照と選択
- **出力ファイル設定**: 生成されるPCAPファイルの保存場所を指定
- **生成オプション**: 詳細なパケット情報のための詳細出力を有効化
- **リアルタイムコンソール**: カラー付きターミナル出力で生成プロセスを監視
- **制御ボタン**: 生成、クリア、終了機能

### ステップバイステップガイド

1. **GUI起動**:
   ```bash
   ./run_gui.sh
   ```

2. **シナリオファイル選択**: "参照" をクリックして `test_scenarios` ディレクトリからYAMLシナリオファイルを選択

3. **出力場所選択**: "名前を付けて保存" をクリックして生成されるPCAPファイルの保存場所を指定

4. **オプション設定**:
   - 詳細なパケット生成情報を見るには "詳細出力" をチェック

5. **PCAP生成**: "[ PCAP生成 ]" をクリックして生成プロセスを開始

6. **進行状況監視**: リアルタイムの生成状況をコンソール出力で確認

### サンプルテストシナリオ

ツールには `test_scenarios` ディレクトリにいくつかの事前構築されたテストシナリオが含まれています：

- **basic_test.yaml**: シンプルなICMP pingとTCPハンドシェイク
- **http_test.yaml**: TCPマクロを使用した完全なHTTPリクエスト/レスポンス
- **dns_test.yaml**: DNSクエリとレスポンス
- **comprehensive_test.yaml**: 混在プロトコルトラフィック（DNS、ICMP、HTTPS）
- **file_payload_real_test.yaml**: ファイルペイロード埋め込みのデモンストレーション

## CLIの使用方法

### コマンドラインオプション

```bash
python main.py <scenario_file> [options]

引数:
  scenario_file         YAMLシナリオファイルのパス

オプション:
  -o, --output OUTPUT   出力PCAPファイルのパス（YAML設定を上書き）
  -v, --verbose         詳細出力を有効化
  -h, --help           ヘルプメッセージを表示
```

### 使用例

```bash
# 基本的な使用
python main.py test_scenarios/basic_test.yaml

# 詳細出力付き
python main.py test_scenarios/http_test.yaml -v

# カスタム出力ファイル
python main.py test_scenarios/dns_test.yaml -o my_dns_traffic.pcap
```

### 処理フロー

1. **起動**: ユーザーがコマンドラインからシナリオファイルを指定してmain.pyを実行する。
2. **シナリオ解析**: scenario_parser.pyがYAMLファイルを読み込み、configとpacketsの定義を解析する。
3. **状態管理初期化**: state_manager.pyがconfigセクションのauto_fields設定に基づき、状態管理オブジェクトを初期化する。
4. **パケット構築ループ**: packetsリストの各定義を順番に処理する。
   a. packet_builder.pyが、パケット定義とstate_managerの現在の状態を基に、Scapyパケットオブジェクトを生成する。
   b. バイナリファイルをペイロードとして含める場合は、ファイルを読み込みパケットに付加する。
   c. パケット生成後、state_manager.pyが次のパケットのために状態（SEQ/ACK番号など）を更新する。
5. **pcap書き出し**: 全てのパケットオブジェクトが生成された後、pcap_writer.pyが指定されたファイル名でpcapファイルに書き出す。
6. **完了**: 処理完了メッセージを表示して終了する。

## YAMLシナリオファイル仕様

### 全体構造

シナリオファイルはconfigとpacketsの2つのトップレベルキーで構成される。

```yaml
# 設定セクション
config:
  # ...

# パケット定義セクション
packets:
  # ...
```

### configセクション

ツールの全体的な挙動を定義する。

```yaml
config:
  # 出力するpcapファイル名 (必須)
  output_file: "challenge.pcap"

  # シナリオ内で使用する変数を定義
  variables:
    CLIENT_IP: "192.168.1.10"
    SERVER_IP: "10.0.0.5"
    CLIENT_MAC: "00:11:22:33:44:55"
    SERVER_MAC: "AA:BB:CC:DD:EE:FF"

  # 自動計算・偽装機能の設定
  auto_fields:
    # trueにすると、TCPセッションを(src_ip, sport, dst_ip, dport)のタプルで追跡し、SEQ/ACKを自動計算
    tcp_session_tracking: true
    # trueにすると、送信元IPアドレスごとにIP IDを自動でインクリメント
    ip_id_increment: true
    # パケット間の遅延にランダムな「ゆらぎ」を追加 (単位: ms)
    delay_jitter_ms: 5
    # OSフィンガープリンティング設定
    os_fingerprint:
      - ip: ${CLIENT_IP}
        ttl: 64         # Linux系OSのデフォルトTTL
        window_size: 64240 # Linux系OSのTCP Window Sizeの例
      - ip: ${SERVER_IP}
        ttl: 128        # Windows系OSのデフォルトTTL
        window_size: 65535 # Windows系OSのTCP Window Sizeの例
```

### packetsセクション

生成するパケットを時系列順にリストで定義する。

#### 基本的なパケット定義

各パケットは辞書として定義する。キーはScapyのレイヤー名（l2, l3, l4, app）に対応する。

```yaml
- description: "説明文（デバッグ用）"
  # 前のパケットからの遅延時間 (ミリ秒)
  delay_ms: 10
  # Scapyの構文で各レイヤーを定義
  l2: Ether(src=${CLIENT_MAC}, dst=${SERVER_MAC})
  l3: IP(src=${CLIENT_IP}, dst=${SERVER_IP})
  l4: TCP(sport=12345, dport=80, flags='S')
  # appレイヤーはDNSなど、l4より上位のプロトコルで使用
  app: DNS(qd=DNSQR(qname="example.com"))
```

auto_fieldsが有効な場合、TCPのseq, ackやIPのidフィールドは省略可能。ツールが自動で補完する。

#### ペイロード定義

ペイロードはpayload（テキスト）とpayload_from_file（バイナリ）で指定する。

```yaml
- description: "HTTP GET Request"
  l4: TCP(sport=12345, dport=80, flags='PA')
  # テキストペイロード
  payload: |
    GET /image.jpg HTTP/1.1\r\n
    Host: ${SERVER_IP}\r\n
    \r\n

- description: "HTTP 200 OK with JPEG image"
  l4: TCP(sport=80, dport=12345, flags='PA')
  # HTTPヘッダ
  payload: |
    HTTP/1.1 200 OK\r\n
    Content-Type: image/jpeg\r\n
    Content-Length: 54321\r\n
    \r\n
  # 外部ファイルから読み込むバイナリペイロード
  # YAMLファイルからの相対パスで指定
  payload_from_file: "files/cat_image.jpg"
```

payloadとpayload_from_fileが両方存在する場合、payloadの内容の後にpayload_from_fileの内容が連結される。

#### 自動化マクロ

頻出する一連のパケット交換を簡潔に記述するためのマクロを定義する。

```yaml
# TCP 3ウェイハンドシェイクを自動生成
- tcp_handshake:
    client: ${CLIENT_IP}:12345
    server: ${SERVER_IP}:80

# TCP セッション終了 (FIN, FIN/ACK, ACK) を自動生成
- tcp_teardown:
    client: ${CLIENT_IP}:12345
    server: ${SERVER_IP}:80
```

## テストと検証

### 自動テスト

ツールには以下を検証する包括的なテストシナリオが含まれています：

- **基本パケット生成**: ICMP、TCPハンドシェイク
- **プロトコルサポート**: HTTP、DNS、TCP、UDP
- **ファイルペイロード埋め込み**: テキストとバイナリファイルの包含
- **エラーハンドリング**: 無効なファイル、不正なYAML、ネットワークエラー
- **状態管理**: TCPセッション追跡とシーケンス番号
- **OSフィンガープリント**: TTLとウィンドウサイズのシミュレーション


### テスト実行

```bash
# 全シナリオをテスト
for scenario in test_scenarios/*.yaml; do
    echo "Testing $scenario..."
    python main.py "$scenario" -v
    echo "---"
done

# tcpdumpで生成されたファイルを検証
tcpdump -r basic_test.pcap -nn
```

## 生成されるPCAPの例

テストシナリオを実行すると、以下のサンプルPCAPファイルが生成されます：

| ファイル | パケット数 | 説明 |
|---------|-----------|------|
| `basic_test.pcap` | 5 | ICMP ping + TCPハンドシェイク |
| `http_test.pcap` | 8 | 完全なHTTPリクエスト/レスポンスセッション |
| `dns_test.pcap` | 4 | example.comとgoogle.comのDNSクエリ |
| `comprehensive_test.pcap` | 12 | 混在トラフィック: DNS、ICMP、HTTPS |
| `file_payload_real_test.pcap` | 10 | 埋め込みファイルペイロード付きHTTP |