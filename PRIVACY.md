# EasySort privacy policy (draft)

Last updated: 14 November 2026

This policy describes the data practices of the EasySort application published
by autodesa. It does not cover Microsoft Store, Windows, Ollama, AI models, or
other separately supplied products and services.

## English

### Summary

EasySort is designed to organize files locally. EasySort does not provide a
publisher-operated server, user account, advertising system, analytics system,
or telemetry service. The application does not intentionally upload the user's
photos, videos, PDFs, classifications, or troubleshooting logs to autodesa.

### Information accessed and purpose

When the user selects folders and starts a task, EasySort accesses the selected
photos, videos, PDFs, filenames, paths, timestamps, metadata, and generated
previews as needed to classify, copy, deduplicate, and report on those files.
This access is necessary to provide the file-organization function requested by
the user.

EasySort sends model requests only to the Ollama endpoint configured by the
application at `http://127.0.0.1:11434`. That address is the user's own
computer. The application client disables HTTP redirects and ignores proxy
environment variables for this connection. EasySort does not contain code that
intentionally sends those model requests to an autodesa server. Ollama is
separate software; its behavior,
configuration, models, optional online features, and updates are governed by
Ollama's own terms and privacy information. Users who require local-only
processing must independently confirm that Ollama and the selected model are
configured for local-only use.

The release process statically rechecks this first-party endpoint boundary and
screens the exact dependency lock for reviewed advertising/telemetry package
names. The scope and limitations of that evidence are documented in
[`docs/LOCAL_ONLY_NETWORK_AUDIT.md`](docs/LOCAL_ONLY_NETWORK_AUDIT.md). Static
analysis is not a guarantee about every possible action of Ollama, Windows, a
model, or another third-party component.

### Local files created

EasySort may create the following data on the user's computer:

- organized copies of the selected source files;
- configuration files, `results.csv`, and `progress.sqlite3` in the selected
  destination;
- troubleshooting logs under `%LOCALAPPDATA%\EasySort\logs` on Windows; and
- a log copy at another location only when the user chooses **Save log**.

Logs may include filenames, paths, model names, categories, progress messages,
and error details. When a new session starts, EasySort removes older
session logs from its standard log directory on a best-effort basis,
aiming to keep roughly the 20 newest; because cleanup errors are
ignored, older logs may remain. Log copies the user saves elsewhere
with **Save log** are separate and are not removed by this cleanup.
Destination data remains until the user deletes it. Local files use the protections provided by the user's device
and selected filesystem; EasySort does not separately encrypt them.

### Disclosure and support

EasySort does not automatically disclose local application data to autodesa.
If a user voluntarily sends a log, screenshot, sample file, or issue report for
support, the publisher receives the information the user chose to send and may
use it to investigate that request. Users should remove private information and
must not attach sensitive files or logs to a public GitHub issue.

Microsoft may process Store transaction, download, diagnostic, or account data
under Microsoft's own privacy terms. Ollama and model providers may process
data according to their own configuration and policies. Those activities are
not controlled by EasySort.

### User controls, access, and deletion

The user chooses the source and destination folders and can stop processing.
The user can review and delete the organized files, `results.csv`,
`progress.sqlite3`, configuration files, and troubleshooting logs with normal
Windows file-management tools. Because EasySort does not maintain a publisher
account or server-side copy of this data, autodesa normally has no remote copy
to access, correct, or delete.

For privacy inquiries and requests about information voluntarily submitted to
the publisher, use the publisher's [privacy contact form](https://docs.google.com/forms/d/e/1FAIpQLSeTVjVJwxaG5Faf3SWdEoWXAOVzpRQcdfrvoO7_OgnjPyowdw/viewform).

For general questions, support, and bug reports, use
<https://github.com/autodesa/easysort/issues>. Do not place personal
information in a public GitHub issue.

### Security and sensitive files

File contents and paths can be sensitive. Users should restrict access to the
source, destination, and log folders and avoid sending unredacted diagnostic
materials. EasySort is not intended to remove passwords from protected PDFs or
to act as encrypted storage.

### Children and changes

EasySort is a general-purpose file utility and is not directed to children.
This policy will be updated when application data practices materially change.
The Store listing must link to the current published version.

## 日本語（参考訳）

EasySortは、選択された写真、動画、PDFを利用者のPC内で整理するよう設計されて
います。autodesaが運用するサーバー、利用者アカウント、広告、アクセス解析、
テレメトリー機能はありません。写真、動画、PDF、分類結果、ログをautodesaへ
自動送信する機能もありません。

モデルへの要求は`http://127.0.0.1:11434`のOllamaへ送ります。これは利用者
自身のPCを示します。この接続ではHTTPリダイレクトを無効にし、プロキシ環境変数
を使用しません。ただしOllamaとモデルは別製品であり、クラウド機能を含む
動作や更新にはそれぞれの条件が適用されます。完全なローカル処理が必要な場合、
利用者自身がOllamaとモデルの設定も確認してください。

振り分け先には整理済みファイル、`results.csv`、`progress.sqlite3`、設定ファイル
が作られます。Windowsでは`%LOCALAPPDATA%\EasySort\logs`にログを保存し、新しいセッションの開始時に古いログを
ベストエフォートで整理して、概ね最新20件程度に保ちます。ただし削除に
失敗した場合はそのまま残ることがあります。利用者が標準のログフォルダ以外に保存したコピーは、この整理の対象外です。ログにはファイル名、パス、モデル名、カテゴリ、エラー等が含まれる
場合があります。これらは通常のWindowsの操作で確認・削除できます。

サポート目的でログ等を送る場合だけ、利用者が選んだ情報をautodesaが受け取り
ます。公開GitHub Issueへ個人情報、未加工のログ、私的ファイルを添付しないで
ください。autodesaへ任意で送った情報に関するプライバシーのお問い合わせや
ご依頼には、[専用フォーム](https://docs.google.com/forms/d/e/1FAIpQLSeTVjVJwxaG5Faf3SWdEoWXAOVzpRQcdfrvoO7_OgnjPyowdw/viewform)をご利用ください。
Microsoft StoreとOllamaによる処理には、それぞれのプライバシー条件
が適用されます。

## Store publication requirement

Microsoft Store policy requires a privacy-policy URL for Win32 products. Before
submission, publish this policy at a stable HTTPS URL, enter that exact URL in
Partner Center, and add an in-application link where required. The publisher
has replaced the public-issue contact flow for privacy requests with the
private contact form linked above.

Official sources reviewed on 14 November 2026:

- [Microsoft Store Policies, section 10.5](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies#105-personal-information)
- [Microsoft Store App Developer Agreement, section 4(h)](https://go.microsoft.com/fwlink/?linkid=528905)

This draft is a technical compliance aid, not legal advice.
