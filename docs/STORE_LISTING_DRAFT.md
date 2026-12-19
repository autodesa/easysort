# EasySort Microsoft Store listing draft

Status: draft for publisher review — not approved for submission

This file prepares the text that can be prepared without a Partner Center
account. It is not evidence that the application has passed certification or
that the legal, privacy, patent, signing, and source-release gates are complete.
The publisher must review the current Partner Center fields and character
limits immediately before submission; this draft does not guess limits that
may change.

## Values that must be supplied before submission

Replace every token below with a stable, reviewed value. Public policy and
source URLs must use unauthenticated HTTPS and must be tested from a browser
that is not signed in to the publisher account.

| Token | Required value |
|---|---|
| `{{PUBLIC_SOURCE_URL}}` | Exact public source for the submitted binary, preferably a release/tag page that identifies its Git commit |
| `{{THIRD_PARTY_SOURCE_URL}}` | Exact third-party source, license, wheel, and relinking materials for the submitted binary |
| `{{PRIVACY_POLICY_URL}}` | Published current version of `PRIVACY.md` |
| `{{STORE_EULA_URL}}` | Published current version of the application-specific `STORE_EULA.md` |
| `{{PRIVATE_SUPPORT_URL}}` | Support form or page that does not require users to disclose personal information publicly |
| `{{PRIVATE_SUPPORT_EMAIL}}` | Monitored private support/privacy email address, if the current Partner Center form accepts or requires one |
| `{{PUBLISHER_WEBSITE_URL}}` | Publisher website or product page |

Do not replace the support tokens with a public GitHub Issue URL. Confirm which
URL and email fields the current Partner Center form actually presents. Remove
unused tokens only after documenting why the corresponding field is not
applicable. Search terms below are candidates, not a claim that Partner Center
accepts that count or length.

The link lists under each locale are a staging checklist, not text to paste
into the Description. Microsoft currently directs publishers not to put URLs
in Description. Put Privacy policy, Website, and Support in the designated
**Properties → Support info** fields; put the application-specific EULA in
**Store listings → Additional license terms**. The Website landing page must
link publicly to the matching source and third-party materials. Certification
notes may repeat the URLs for reviewers but are not a public substitute.

---

## English (default Store language)

### Product name

EasySort

### Short description

Organize copies of photos, videos, and PDFs with a local Ollama vision model on
your Windows PC.

### Description

EasySort helps you organize large local collections of photos, videos, and
PDFs. Choose a source and destination, prepare categories, and let a
vision-capable model served by Ollama on your PC classify the files into a
reviewable folder structure.

EasySort copies files instead of moving or deleting the originals. It detects
byte-for-byte duplicates of each file type with SHA-256, keeps one copy per
selected category, records results in CSV, and stores progress locally so an
interrupted run can resume. Each year has separate Photos and Videos folders
with their own categories. PDFs use the shared Documents tree under that year's PDF folder.

The EasySort application sends model requests to the fixed local endpoint
`127.0.0.1:11434`. It has no publisher-operated account, advertising system,
analytics service, or telemetry service. Ollama and the selected model are
separate products that the user installs and configures. To obtain the intended
local-processing benefit, disable Ollama cloud features, use a downloaded local
vision model, and select source and destination folders that are not synced by
a cloud storage service. Internet access is still used to obtain the Store app,
Ollama, models, and updates, and those separate products and services have their
own data practices.

AI classification can be wrong. Review the organized copies and `results.csv`;
do not delete source files based only on the classification. Videos are sampled
from up to four frames and their audio is not analyzed. Password-protected,
damaged, or page-less PDFs cannot be classified. Processing speed depends
strongly on the selected model, hardware, file types, and collection size.

This Microsoft Store edition does not open HEIC or HEIF files. Convert them to
JPEG, PNG, TIFF, WebP, or another supported format before sorting. Other image,
video, and PDF extensions can still fail when a file is damaged or its codec is
not supported.

EasySort is free software licensed under `GPL-3.0-or-later`. The price of the
official Store package covers the convenience of publisher-built, Microsoft
Store-signed
delivery, Store installation and updates, and any support expressly promised
in this listing. Purchase does not remove the rights granted by the GPL,
including the rights to inspect, modify, copy, and redistribute the covered
software and its corresponding source.

### Key features

- Local classification through the fixed Ollama endpoint on the user's PC
- Photos, videos, and PDFs copied into a reviewable folder structure
- A shared Documents tree for photos, videos, and PDFs, including contracts, payslips, and product manuals
- SHA-256 duplicate detection within each file type, with one copy per selected category
- Safe resume after interruption using local SQLite progress data
- English, Japanese, and Simplified Chinese interface and folder-name options
- Local CSV results, troubleshooting logs, and an unsorted-files folder
- Originals are not moved or deleted

### Requirements and disclosures

- Windows x64. The separately installed Ollama application currently requires
  Windows 10 22H2 or later; confirm its current official requirements before
  publishing the listing.
- Ollama and a downloaded vision-capable local model are required and are not
  included in the EasySort Store package.
- A supported discrete GPU is recommended. CPU-only operation may be very slow.
  As practical guidance rather than a guaranteed minimum, start with 16 GB of
  system RAM for a smaller model; larger models may need 32 GB or more and
  substantial GPU memory.
- Reserve disk space for Ollama, the selected model, application files, logs,
  and organized copies. The destination may need space comparable to the source
  collection.
- Model quality and speed vary. EasySort is not encrypted storage and does not
  remove passwords from protected PDFs.
- The Store edition skips HEIC/HEIF. Video support depends on the codecs that
  the packaged OpenCV runtime can decode.
- EasySort is not affiliated with or endorsed by Ollama, model authors,
  Microsoft, or codec projects.

### Candidate search terms

file organizer; photo organizer; video organizer; PDF organizer; local AI;
Ollama; duplicate file detection; local file organization

### Submission-field link staging (do not paste into Description)

- Source code: `{{PUBLIC_SOURCE_URL}}`
- Third-party source and license materials: `{{THIRD_PARTY_SOURCE_URL}}`
- Privacy policy: `{{PRIVACY_POLICY_URL}}`
- Application-specific Store terms: `{{STORE_EULA_URL}}`
- Private support: `{{PRIVATE_SUPPORT_URL}}` / `{{PRIVATE_SUPPORT_EMAIL}}`
- Publisher website: `{{PUBLISHER_WEBSITE_URL}}`

---

## 日本語

### 製品名

EasySort

### 短い説明

Windows PC上のローカルOllama画像モデルで、写真・動画・PDFのコピーを整理します。

### 詳細説明

EasySortは、PCに保存された大量の写真・動画・PDFを整理するためのアプリです。
検索元と振り分け先を選び、カテゴリを準備すると、PC上のOllamaが提供する画像入力
対応モデルを使って、確認しやすいフォルダ構成へ分類します。

元ファイルは移動・削除せず、振り分け先へコピーします。写真・動画・PDFの種類ごとにSHA-256で
内容が完全に同じファイルを検出し、選ばれた分類先ごとに1つのコピーを共有します。結果は
CSVへ記録し、進行状況をPC内へ保存するため、中断後も再開できます。年別の「写真」と「動画」
フォルダで、それぞれの分類を使って整理します。PDFはその年の「PDF」フォルダにある共通の「文書」ツリーに整理します。

EasySort本体がモデルへ送る要求の接続先は、PC内の固定アドレス
`127.0.0.1:11434`です。EasySortには、発行者が運用する利用者アカウント、広告、
アクセス解析、テレメトリーのサービスはありません。ただし、Ollamaと選択した
モデルは利用者が別途インストール・設定する別製品です。ローカル処理のメリットを
保つには、Ollamaのクラウド機能を無効にし、ダウンロード済みのローカル画像モデルを
使用し、OneDrive等と同期していないローカルフォルダを選んでください。Storeアプリ、
Ollama、モデル、更新の取得にはインターネットを使用し、それぞれ別のデータ取扱条件が
適用されます。

AIの分類は誤ることがあります。整理後のコピーと`results.csv`を確認し、分類結果だけを
根拠に元ファイルを削除しないでください。動画は最大4フレームの画像だけを解析し、音声は
解析しません。パスワード付き・破損・ページのないPDFは分類できません。処理速度は、
モデル、PC性能、ファイル形式、件数によって大きく変わります。

Microsoft Store版はHEIC / HEIFファイルを開きません。整理前にJPEG、PNG、TIFF、
WebP等へ変換してください。その他の対応拡張子でも、破損や未対応コーデックにより
処理できない場合があります。

EasySortは`GPL-3.0-or-later`で提供する自由ソフトウェアです。公式Store版の価格は、
発行者がビルドしMicrosoft Storeが署名したパッケージ、Storeからの導入と更新、
この掲載ページで明示する
サポート等の利便性に対するものです。購入後も、ソースコードの調査、改変、複製、再配布
を含むGPL上の権利は失われません。

### 主な機能

- PC内の固定Ollama接続先を利用したローカル分類
- 写真・動画・PDFを確認しやすいフォルダ構成へコピー
- 写真・動画・PDFで共通の文書ツリーを使い、契約書・給与明細・製品の取扱説明書などを分類
- SHA-256による完全一致ファイルの重複検出
- ローカルSQLiteの進行状況を使った中断・再開
- 英語・日本語・簡体字中国語の画面とフォルダ名
- PC内のCSV結果、トラブルシューティングログ、振り分け不能フォルダ
- 元ファイルを移動・削除しない設計

### 動作要件と重要事項

- Windows x64。別途インストールするOllamaは、現在Windows 10 22H2以降を要件と
  しています。公開直前にOllama公式の最新要件を再確認してください。
- Ollamaと、ダウンロード済みの画像入力対応ローカルモデルが必要です。EasySortの
  Storeパッケージには含まれません。
- 対応する単体GPUを推奨します。CPUだけでは非常に遅くなる場合があります。保証された
  最低要件ではなく実用上の目安として、小さめのモデルはRAM 16 GB以上から試し、
  大きなモデルではRAM 32 GB以上と十分なGPUメモリを用意してください。
- Ollama、選択モデル、アプリ、ログ、整理後のコピー用の空き容量が必要です。振り分け先
  には元データと同程度の容量が必要になる場合があります。
- 分類品質と速度はモデルにより異なります。EasySortは暗号化保管庫ではなく、PDFの
  パスワードを解除しません。
- Store版はHEIC / HEIFをスキップします。動画は同梱OpenCVがデコードできる
  コーデックに限られます。
- EasySortは、Ollama、モデル作者、Microsoft、コーデックプロジェクトの関連製品・
  推奨製品ではありません。

### 検索語候補

ファイル整理、写真整理、動画整理、PDF整理、ローカルAI、Ollama、
重複ファイル検出、ローカルファイル整理

### 提出欄用リンクの準備（詳細説明へ貼り付けない）

- ソースコード：`{{PUBLIC_SOURCE_URL}}`
- 第三者ソース・ライセンス資料：`{{THIRD_PARTY_SOURCE_URL}}`
- プライバシーポリシー：`{{PRIVACY_POLICY_URL}}`
- アプリ固有のStore利用条件：`{{STORE_EULA_URL}}`
- 非公開サポート窓口：`{{PRIVATE_SUPPORT_URL}}` / `{{PRIVATE_SUPPORT_EMAIL}}`
- 発行者Webサイト：`{{PUBLISHER_WEBSITE_URL}}`

---

## 简体中文

### 产品名称

EasySort

### 简短说明

使用 Windows 电脑上的本地 Ollama 图像模型整理照片、视频和 PDF 的副本。

### 详细说明

EasySort 用于整理保存在电脑上的大量照片、视频和 PDF。选择源目录和目标目录并准备
分类后，应用会使用由本机 Ollama 提供、支持图像输入的模型，将文件复制到便于检查的
文件夹结构中。

EasySort 不会移动或删除原文件。它使用 SHA-256 分别检测照片、视频和 PDF 中字节完全相同的文件，
在每个选定的分类下保留一个副本。结果会记录到 CSV，处理进度保存在本机，因此中断后
可以继续。每个年份下的“照片”和“视频”文件夹各有自己的分类。PDF 保存在对应年份的“PDF”文件夹下，使用共用的“文档”分类树。

EasySort 应用向模型发送请求时只使用本机固定地址 `127.0.0.1:11434`。EasySort 不提供
由发布者运营的用户账户、广告、分析或遥测服务。不过，Ollama 和所选模型是由用户另行
安装及配置的独立产品。为了获得预期的本地处理优势，请关闭 Ollama 云功能，使用已下载的
本地图像模型，并选择未与 OneDrive 等云存储服务同步的本地文件夹。下载 Store 应用、
Ollama、模型和更新仍会使用互联网；这些独立产品和服务分别有自己的数据处理规则。

AI 分类可能出错。请检查整理后的副本和 `results.csv`，不要只根据分类结果删除原文件。
视频最多抽取四帧图像，音频不会被分析。受密码保护、损坏或没有页面的 PDF 无法分类。
处理速度会因模型、电脑性能、文件格式和文件数量而有很大差异。

Microsoft Store 版本不会打开 HEIC / HEIF 文件。请先转换为 JPEG、PNG、TIFF、WebP
或其他支持的格式。即使扩展名受支持，文件损坏或编解码器不受支持时仍可能处理失败。

EasySort 是按照 `GPL-3.0-or-later` 发布的自由软件。官方 Store 软件包的价格用于发布者
构建并由 Microsoft Store 签名的软件包、Store 安装及更新，以及本页面明确承诺的支持等
便利服务。购买不会
取消 GPL 授予的权利，包括查看、修改、复制和再分发软件及其对应源代码的权利。

### 主要功能

- 通过电脑上的固定 Ollama 地址进行本地分类
- 将照片、视频和 PDF 复制到便于检查的文件夹结构
- 照片、视频和 PDF 共用文档分类树，可识别合同、工资单、产品说明书等文件
- 使用 SHA-256 检测内容完全相同的重复文件
- 使用本机 SQLite 进度数据在中断后继续处理
- 提供英语、日语和简体中文界面及文件夹名称选项
- 在本机保存 CSV 结果、故障排查日志和无法分类文件夹
- 不移动或删除原文件

### 运行要求和重要说明

- Windows x64。另行安装的 Ollama 目前要求 Windows 10 22H2 或更高版本；发布前请
  再次核对 Ollama 官方的最新要求。
- 必须另行安装 Ollama 并下载支持图像输入的本地模型；EasySort Store 软件包不包含它们。
- 建议使用受支持的独立显卡。仅使用 CPU 时可能非常慢。以下是实际使用建议而不是保证的
  最低配置：较小模型可从 16 GB 系统内存开始尝试；较大模型可能需要 32 GB 以上内存和
  较大的显存。
- 请为 Ollama、所选模型、应用、日志和整理后的副本预留空间。目标目录可能需要接近源文件
  集合大小的可用空间。
- 分类质量和速度因模型而异。EasySort 不是加密存储工具，也不会移除 PDF 密码。
- Store 版本会跳过 HEIC / HEIF。视频支持取决于随附 OpenCV 能否解码相应编解码器。
- EasySort 与 Ollama、模型作者、Microsoft 或编解码器项目不存在隶属或认可关系。

### 搜索词候选

文件整理、照片整理、视频整理、PDF整理、本地AI、Ollama、重复文件检测、
本地文件整理

### 提交字段链接准备（不要粘贴到说明中）

- 源代码：`{{PUBLIC_SOURCE_URL}}`
- 第三方源代码和许可证资料：`{{THIRD_PARTY_SOURCE_URL}}`
- 隐私政策：`{{PRIVACY_POLICY_URL}}`
- 应用专用Store许可条款：`{{STORE_EULA_URL}}`
- 私密支持渠道：`{{PRIVATE_SUPPORT_URL}}` / `{{PRIVATE_SUPPORT_EMAIL}}`
- 发布者网站：`{{PUBLISHER_WEBSITE_URL}}`

---

## Screenshot and asset plan

Use only synthetic files and invented names. Screenshots, `results.csv`, logs,
and paths must not expose the publisher's or a tester's real personal data.
Capture the final Store-profile release-candidate UI rather than a Python, BAT, PowerShell, or
developer build screen.

Prepare, at minimum, these candidate scenes in English and consider localized
equivalents for Japanese and Simplified Chinese:

1. Main window with synthetic source/destination paths, the local model field,
   UI language, folder-name language, and the Store HEIC/HEIF notice visible.
2. Prepared categories and a synthetic destination tree that demonstrates
   year / Photos / Documents / Tickets / Transport, year / Videos / People / Narration, and year / PDF / Documents / Contracts / Housing.
3. Sorting in progress with only synthetic filenames and no sensitive log text.
4. Completed result showing copied, exact-duplicate, skipped, and failed counts,
   plus the local `results.csv` and unsorted-files location.
5. Troubleshooting controls showing that logs can be opened and saved locally.

Do not include an Ollama, Windows, Microsoft, model-provider, or codec-project
screen/logo unless its current branding rules and screenshot rights have been
reviewed. Do not imply endorsement. Verify the current Partner Center screenshot
count, orientation, dimensions, file size, and localization rules instead of
relying on historical limits.

The MSIX tile assets are separate from listing screenshots. The repository's
current required filenames and pixel dimensions are documented in
[`packaging/msix/README.md`](../packaging/msix/README.md). Replace every
development placeholder with final artwork for which the publisher has rights.

## Final publisher review before copying text

- Confirm every factual statement against the exact release candidate and current
  Ollama behavior.
- Replace all `{{...}}` tokens and confirm each public URL without signing in.
- Enter `STORE_EULA.md` as the application-specific terms; do not accept terms
  that remove GPL permissions.
- Recheck Partner Center's current field names, character limits, search-term
  rules, localization rules, age-rating questions, accessibility declarations,
  and screenshot requirements.
- Ensure the price and support promises match what will actually be provided.
- Keep HEIC/HEIF disabled in the submitted Store profile unless the separate
  codec and patent review has been completed.
- Obtain the legal, patent, privacy, consumer-law, tax, export, trademark, and
  Store-policy reviews required by `STORE_RELEASE_CHECKLIST.md`.
