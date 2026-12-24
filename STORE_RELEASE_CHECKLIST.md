# EasySort Microsoft Store 公開チェックリスト

最終確認日：2026年11月16日

このチェックリストは公開可否を判断するためのゲートであり、現在のリポジトリが
すでにMicrosoft Storeへ公開できる状態であることを示すものではありません。
チェックを付ける各項目は、実際に提出する未署名MSIXと同一のバイナリおよび
ソースリビジョンについて確認してください。署名が必要な試験では、その未署名MSIX
から派生し、論理payloadが同じで署名metadataだけが異なると検証されたコピーを
使用します。法務および特許に関する確認は、公開者の責任で行う必要があります。

料金、手数料、提出画面、証明書要件は変更される場合があります。以下の金額と
選択肢は上記確認日時点の公式情報に基づきます。契約直前には、リンク先と実際の
申込み画面をもう一度確認してください。

## 目次

0. [最安構成（推奨）](#0-最安構成推奨)
1. [GPLとStoreのライセンス条件](#1-gplとstoreのライセンス条件)
2. [ソースと依存関係の厳密な証跡](#2-ソースと依存関係の厳密な証跡)
3. [プライバシーとローカル処理](#3-プライバシーとローカル処理)
4. [MSIXのID、内容、および署名](#4-msixのid内容および署名)
5. [製品掲載情報と第三者](#5-製品掲載情報と第三者)
6. [法務、特許、および運用上の最終承認](#6-法務特許および運用上の最終承認)
7. [公開当日の順序](#7-公開当日の順序)
8. [参照したMicrosoft公式資料](#このチェックリストで参照したmicrosoft公式資料)

## 0. 最安構成（推奨）

### 結論

EasySortを有料でMicrosoft Storeだけから配布する場合、最も固定費を抑えやすい
構成は次のとおりです。

1. 新規登録料が無料の**Company開発者アカウント**を使う。
2. 現在の`store-no-heif`版を**MSIX**で提出する。
3. 厳格に検証した未署名MSIXを提出し、無料の自己署名コピーは提出前テストだけに
   使う。公開版の署名はStoreに任せる。
4. ソースは無料の公開GitHubリポジトリ、固定リリース資料はGitHub Releases、
   Privacy・EULA・SupportはGitHub Pagesへ置く。
5. 前段の検証にはGitHub-hosted runnerを使う。最終ビルドと試験署名は隔離したOCIの
   Windows Server 2022インスタンスで手動実行し、EasySort独自の必須チェックである
   WACKはAkio本人が手元のWindows 11 PCで行う。
6. 販売開始時はMicrosoftの決済を使い、独自決済システムを作らない。
7. HEIC/HEIFをStore版へ戻さず、販売地域を最初は必要最小限に絞る。

Microsoftの現行案内では、収益目的・事業としてアプリを公開する個人開発者や
フリーランサーもCompanyアカウントの対象です。Individualアカウントは、事業・
職業と関係しない趣味、学校、個人プロジェクト向けです。登録料を避けるために
Individualを選ぶ必要はありません。新しい登録経路では、どちらも登録料は無料です。
IndividualからCompanyへの変更はできないため、有料販売するEasySortでは最初から
Companyを選びます。

- 登録開始：[Microsoft Store developer account](https://storedeveloper.microsoft.com/)
- 公式手順：[Partner Centerで開発者アカウントを開設する](https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/open-a-developer-account)
- 登録後の提出画面：[Partner Center Apps and Games](https://aka.ms/submitwindowsapp)

Companyの確認では、D-U-N-S番号または公的な事業書類、事業者のドメインと一致する
業務用メールなどを求められる場合があります。GmailやYahooなどの個人用メールは、
Company確認用メールとしては公式案内上サポートされません。登録料は無料でも、
事業用ドメインやメールをまだ持っていない場合は、その取得費用が発生します。
既存の事業用ドメインと書類があれば、それを使うのが最安です。

有料アプリの売上を受け取るには、Partner Centerの**Account settings → Payout and
tax profile**で支払先口座と税務profileも作成・検証します。銀行情報、Tax ID、
該当するW-8/W-9等が必要になる場合があります。登録だけで終わりではありません。

- 必須条件：[Partner Center account setup - payout and tax profiles](https://learn.microsoft.com/en-us/partner-center/account-settings/partner-center-account-setup#payout-and-tax-profiles-and-assignment)
- 作成手順：[Set up your payout account](https://learn.microsoft.com/en-us/partner-center/account-settings/set-up-your-payout-account)
- 支払時期・しきい値：[Getting paid through Partner Center](https://learn.microsoft.com/en-us/partner-center/marketplace-offers/marketplace-get-paid)

### 費用と選択肢

| 必要なもの | 最安の推奨案 | 費用の考え方 | 選ばない案・代替案 |
|---|---|---|---|
| Store開発者登録 | 新規Companyアカウント | 登録料無料。事業確認用ドメイン等は別 | 収益目的なのにIndividualを選ばない |
| 売上の受取 | Payout and tax profileを検証 | Profile作成に固定費なし。銀行・税務費用は別 | 未検証のまま有料公開しない |
| ソース公開 | GitHub Freeの公開リポジトリ | 無料 | privateのままでは認証なしで公開できない |
| 固定リリース資料 | GitHub Releases | 無料。1ファイル2 GiB未満 | Actions artifactは一時保存なので使わない |
| EULA・Privacy・Support | 公開repoのGitHub Pages | 無料 | 独自ドメインは公開初期には不要 |
| 非公開問い合わせ | 専用の無料メール | 無料 | 個人情報を公開Issueへ投稿させない |
| 前段の検証CI | public repoの標準GitHub-hosted runner | 現行の公開repo標準利用は無料。privateは分数・保存量に注意 | 履歴監査後にpublic化して実行 |
| 最終工程（手動） | 隔離したOCIの一時Windowsインスタンスと既存のWindows 11 PC | OCIの稼働時間・ストレージ・転送費などを確認 | 検証後は一時インスタンスを廃棄 |
| Store提出ファイル | roundtrip検証済み未署名MSIX | 無料 | 自己署名した試験コピーは提出しない |
| 提出前署名 | 自己署名テスト証明書 | 無料。一般利用者向け配布には不適切 | Store専用ならCA証明書を買わない |
| Store公開版の署名 | Microsoft Storeによる署名 | 無料 | 直接配布するときだけ有料署名を検討 |
| 決済 | Microsoft commerce | 初期固定費なし。非ゲームは売上の15% | 自前決済は実装・税務・返金対応が必要 |
| アイコン・画像 | 自作＋Windows標準ツール | 無料 | 有料素材や権利不明素材を使わない |
| HEIC/HEIF | `store-no-heif`のまま除外 | 同梱HEIF stackの調査範囲を縮小 | x265等を戻すと調査・許諾範囲が増える |
| 法務確認 | 論点を絞った固定料金相談 | 金額は専門家と地域による | 自動テストやAIだけで最終承認しない |

既存PC、既存の事業用ドメインとメールを使い、GitHubの無料条件・含有枠を超えない
場合、Store登録、GitHub公開基盤、標準のpublic-repo CI、Store署名について追加の
固定費を0円にできます。OCIの利用料は別途見積もります。FFmpeg、PDFium、Store候補の
前段jobはGitHub-hosted Ubuntu/Windows runnerで実行します。privateのまま実行すると
Actions minutesを消費する可能性があります。前段job間の証跡はrun IDと試行番号で
区別したActions cacheで受け渡し、候補検証workflowで一時的なdraft Releaseに
書き出します。手動の最終工程の証跡は非公開のリリース記録に保管します。
[GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
で使用量を確認します。電気代、事業確認、税務、専門家確認の費用も別です。

### 決済の選択肢

- **A：Microsoft commerce（公開開始時の推奨）**
  非ゲームアプリのStore手数料は売上の15%です。売上がない間の決済固定費を抑え、
  独自の購入画面、返金処理、領収処理などの実装を減らせます。
- **B：自前のcommerce**
  非ゲームアプリではMicrosoftへのStore手数料を0%にできる選択肢がありますが、
  決済会社の手数料、実装、税務、返金、不正利用、問い合わせ対応が必要です。
  売上が小さい初期には、総費用と作業時間がAより高くなりやすいため選びません。

公式比較：[Choice of commerce platform](https://learn.microsoft.com/en-us/windows/apps/publish/get-started#choice-of-commerce-platform)

最初は販売地域を、販売主体の所在地と主要市場だけに絞ると、翻訳、消費者法、税、
特許の確認範囲を減らせます。価格と地域は
[Price and availability](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/price-and-availability)
で設定し、売上とサポート体制が整ってから追加します。

### 誰が何を行うか

| 担当 | 内容 |
|---|---|
| GitHub Actions | 依存関係、FFmpeg、PDFium、SBOM、開発用MSIXとその動作検証、同一runの証跡 |
| 手動実行の担当者 | OCI上での最終パッケージ作成、承認後の試験署名、インストール検証、証跡の照合・保管、後片付け |
| 公開者（Akio） | Company登録、公開URL、最終画像、署名前の外部承認、Windows 11でのWACK、価格・地域、別途のStore提出承認 |
| 法律・税務の専門家 | EULAとGPL、PDFium資料、codec特許、Privacy、消費者法、税の最終判断 |

自動テストの成功は、Storeへの提出、法的適合、特許許諾、または税務上の判断を
自動的に承認するものではありません。

## 1. GPLとStoreのライセンス条件

### 最安の具体策

ソースコード、EULA、Privacy、第三者資料の公開先をすべてGitHubへまとめれば、
独自サーバーや独自ドメインを契約せずに運用できます。このリポジトリがprivateの
間は、Store審査担当者や利用者が認証なしでソースを取得できません。配布開始前に
公開リポジトリへ変更し、ログアウトしたブラウザでも開けることを確認します。

privateからpublicへ変更する前に、現在のファイルだけでなく**Git履歴全体**を確認
します。APIキー、token、パスワード、個人名を含むローカルパス、写真・ログ、契約上
公開できない素材、再配布権を確認していないバイナリが1つでも見つかった場合は、
先に公開を止めます。秘密情報は履歴から消すだけでなく、発行元で失効・再発行します。
無料のローカル確認には[Gitleaks](https://github.com/gitleaks/gitleaks)を利用でき、
履歴修正が必要な場合はGitHub公式の
[Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
に従います。履歴の書き換えは共同作業者へ影響するため、バックアップを取り、公開前に
別の確認者または別のクリーンなcloneでも再検査します。
[リポジトリ公開範囲の変更手順](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility)
を読み、**Settings → General → Danger Zone → Change repository visibility**で対象名を
再確認してからpublicへ変更します。

使用するURLの例は次のとおりです。`v1.0.0`は例なので、実際のStore提出版と同じ
タグへ置き換えます。URLは公開設定が完了するまで有効になりません。

| 用途 | 使用するURLの例 |
|---|---|
| 公開リポジトリ | `https://github.com/autodesa/easysort` |
| 固定リリース | `https://github.com/autodesa/easysort/releases/tag/v1.0.0` |
| タグの参照ページ | `https://github.com/autodesa/easysort/tree/v1.0.0` |
| GitHub Pagesトップ | `https://autodesa.github.io/easysort/` |
| EULA | `https://autodesa.github.io/easysort/store-eula/` |
| Privacy Policy | `https://autodesa.github.io/easysort/privacy/` |
| Support | `https://autodesa.github.io/easysort/support/` |

上記のPages URLは予定例であり、現時点で公開済みとは限りません。このURL構成を
使う場合は、まずリポジトリ直下の`STORE_EULA.md`と`PRIVACY.md`に残る公開Issueの
問い合わせ案内を、3節で選んだ専用メールまたは非公開Support URLへ置き換えます。
その後、公開前に`docs/index.md`、`docs/store-eula/index.md`、
`docs/privacy/index.md`、`docs/support/index.md`を作り、EULAとPrivacyの内容を
リポジトリ直下の原本と一致させます。原本をそのまま別階層へコピーすると
`LICENSE`等の相対リンクが壊れるため、Pages側では`relative_url`または
`/easysort/...`から始まるproject内URLへ直します。リポジトリをpublicに
した後、GitHubの
**Settings → Pages → Build and deployment → Deploy from a branch**で`main`の
`/docs`を選んで保存します。生成された実URLを確認してからPartner Centerへ
入力し、予定URLだけを先に登録しないでください。

- GitHub Pages公式：[About GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/about-github-pages)
- 初回設定：[GitHub Pages quickstart](https://docs.github.com/en/pages/quickstart)
- リリース公式：[About releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases)
- 改変不能なリリース：[Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)

GitHub PagesはGitHub Freeの公開リポジトリなら無料です。独自ドメインは不要です。
GitHub Releasesは1リリースにつき最大1,000個、1ファイル2 GiB未満のassetを扱え、
現在約850 MiBのPDFium資料は1ファイルで収まります。2 GiBへ近づいた場合は、
PDFium、FFmpeg、wheelhouseなど論理的な単位で分割し、全ファイル名とSHA-256を
`SHA256SUMS.txt`およびマニフェストへ記録します。

### 初心者向けの公開手順

次の操作は、2節の手順で正確なリリース資料を生成・検証した後に行います。

1. mainへ対象コミットをマージし、提出バージョンと同じタグを作る。
2. `git archive`で作られ、パッケージ内の`BUILD-INFO.txt`と結び付く正確な
   `EasySort-Source-<commit>.zip`を用意する。GitHubが自動表示するSource code
   ZIPだけに依存しない。
3. GitHub Releaseをdraftとして作り、ソース、第三者資料、wheelhouse、SBOM、
   マニフェスト、`SHA256SUMS.txt`を追加する。
4. 各SHA-256を別のクリーンなフォルダで検証する。可能ならImmutable Releasesを
   有効にしてから公開する。
5. GitHub PagesでEULA、Privacy、Supportを公開する。公開した内容がリポジトリ内の
   `STORE_EULA.md`と`PRIVACY.md`に一致することを確認する。
6. draft内のassetがすべて最終版であることを再確認して、GitHub Releaseを公開する。
7. 公開後、シークレットウィンドウまたはログアウトしたブラウザで、Releaseを含む
   全URLを開く。EULA、Privacy、Support本文内のリンクも1本ずつクリックする。
   draftのReleaseは匿名では開けないため、公開前の確認で代用しない。

GitHub Actions artifactは既定の保存期間があり、privateリポジトリでは認証も
必要です。正式なGPL対応ソースの公開場所には使用しません。
[Actions artifactの説明](https://docs.github.com/en/actions/managing-workflow-runs-and-deployments/managing-workflow-runs/downloading-workflow-artifacts)
を参照してください。

このリポジトリでは`tools/build_compliance.py`、`tools/build_spdx_sbom.py`、
`tools/prepare_third_party_sources.py`、`tools/prepare_pydantic_cargo_sources.py`が
資料を生成・検証します。後述の候補検証workflowと手動の最終工程に従います。

### 最終チェック

- [ ] privateリポジトリをpublicへ変更する前に、Git履歴全体を秘密情報、個人データ、
  非公開素材、第三者バイナリについて監査する。見つかったcredentialは失効・再発行し、
  必要な履歴修正後にクリーンなcloneで再検査する。
- [ ] バイナリを配布する前に、そのリリースと完全に一致するソースリポジトリを
  公開し、認証なしでアクセスできることを確認する。
- [ ] [`STORE_EULA.md`](STORE_EULA.md)を安定したHTTPS URLで公開し、そのURLを
  Partner Centerの商品説明資料に記載する。
- [ ] すべての対象市場で、Partner Centerがアプリ固有のライセンス条件を使用する
  ことを確認する。Microsoft標準アプリケーションライセンス条項へ暗黙に依存
  しないこと。現行の別紙G（Exhibit G）は、複製物の公開、アプリケーションの譲渡、
  リバースエンジニアリングなど、GPLが許可する行為を禁止しているため、GPLの
  権利と矛盾する。
- [ ] Storeの説明に、公式パッケージは有料である一方、EasySortは引き続き
  `GPL-3.0-or-later`であり、入手者には改変および再配布の権利があることを
  明記する。
- [ ] 最終パッケージに、`LICENSE`、`LICENSE.md`、`STORE_EULA.md`、
  `SOURCE_CODE.md`、`BUILD-INFO.txt`、`THIRD_PARTY_NOTICES.md`、生成された
  すべての第三者ライセンスディレクトリ、および
  `EASYSORT-SPDX-SBOM.spdx.json`を含める。確認済みの
  `LOCAL-NETWORK-POLICY.json`と、再現可能な`LOCAL-NETWORK-AUDIT.json`も
  含める。
- [ ] Store用の正確なロックファイルと、確認済みのPythonランタイムマニフェストを
  指定して`tools/build_compliance.py --verify-only`を実行する。パッケージと
  バージョンの組み合わせ、各ライセンスファイルのサイズとSHA-256、ライセンス
  ツリーに含まれる全ファイル、および決定論的に生成される
  `THIRD_PARTY_NOTICES.md`が、欠落・変更・余分なファイルなしで再現されることを
  確認する。
- [ ] ステージングフォルダだけでなく、インストール後のパッケージも調べ、MSIXの
  インストール後も通知文書とソース入手手順を参照できることを確認する。

## 2. ソースと依存関係の厳密な証跡

### 最安の具体策

追加のファイル配布サービスを契約せず、前節と同じGitHub Releaseへ、完全に一致する
ソース、wheelhouse、FFmpeg/PDFium資料、SBOM、チェックサムを置きます。公開URLを
別サービスへ分散させない方が、リンク切れと更新漏れも減らせます。

GitHub Releaseへ最低限、次の名前で保存します。`<commit>`には40文字の完全な
GitコミットIDを使用します。

- `EasySort-Source-<commit>.zip`
- `EasySort-Third-Party-Sources-<commit>.zip`
- `EasySort-PDFium-Materials-<commit>.zip`（2 GiB未満であること）
- `EasySort-FFmpeg-Relink-Evidence-<commit>.zip`
- `EasySort-Store-Wheelhouse-<commit>.zip`
- `EASYSORT-SPDX-SBOM.spdx.json`
- `SHA256SUMS.txt`
- 公開用のソース・依存関係のマニフェストとhandoff JSON

手元の外付けドライブなどにも同じファイルを1部保存します。クラウドバックアップを
追加契約する必要はありませんが、GitHub上のコピーだけを唯一の保存先にはしません。

### 実行順

前段の候補検証workflowは、公開リポジトリのリリースタグと**同じコミット**から
実行します。ブラウザでは**Actions → Prepare Store automated review candidate →
Run workflow**を開き、**Use workflow from**で
リリース用refを選びます。Web画面でタグを選べない場合は、タグのコミットだけを指す
保護された一時リリースbranchを選ぶか、GitHub CLIで次のようにタグを明示します。

```powershell
gh workflow run prepare-store-review-candidate.yml --ref v1.0.0
```

`v1.0.0`は実際のタグへ置き換えます。run画面、handoff JSON、候補の
`BUILD-INFO.txt`の`Source-Commit`がすべて公開タグの40文字のコミットIDと一致し、
`Source-Repository`がその公開リポジトリを指すことを確認します。別のリポジトリや
コミットの成果物は混ぜません。

1. 前回の候補検証のexport jobが完了し、対応する`easysort-run-*` cacheが
   API一覧から消えたことを確認してから、
   `.github/workflows/prepare-store-review-candidate.yml`を対象タグ/refから手動実行する。
2. 同一runの`STORE-CANDIDATE-HANDOFF.json`、Store wheelhouse、FFmpeg/PDFium証跡、
   development candidateがすべて成功したことを確認する。
   [証跡の取得・削除手順](docs/STORE_RELEASE_ORCHESTRATION.md#coordinator-retrieval-and-cleanup)
   に従い、`store-evidence-run-<run_id>-<run_attempt>`の全assetを取得する。
   `SHA256SUMS.txt`と手元の証跡を検証し、一時draftを削除してcacheの残存を確認する。
   このdraftは公開しない。
3. URL、Company情報、Partner Centerの割り当て値、最終画像を準備する。
4. [手動署名手順書](docs/MANUAL_SIGNING_RUNBOOK.md)に従い、同一run・同一試行の
   候補とwheelhouseを隔離したOCIのWindowsインスタンスで検証する。公開コミットと
   署名前のマニフェストのハッシュについてAkioの外部承認を得て記録した後に限り、
   テスト証明書を作成する。WACKはAkio本人がWindows 11 PCで実行する。
5. `SIGNING-MANIFEST.json`、`release-readiness.json`、検証証跡を非公開で保存する。
   提出候補の`EasySort-unsigned.msix`と試験専用の`EasySort-signed.msix`を区別し、
   それぞれのSHA-256を記録する。
6. 公開が必要な資料だけを同じバージョンのGitHub Releaseへ移し、再度SHA-256を
   検証する。

development candidateは、プレースホルダーIDや画像を含む検証用です。名前に
`do-not-submit`が付く成果物をPartner Centerへ提出しないでください。

詳しい証跡の意味と再現手順は、次を参照します。

- [`docs/STORE_RELEASE_ORCHESTRATION.md`](docs/STORE_RELEASE_ORCHESTRATION.md)
- [`docs/PDFIUM_DEPS_SOURCES.md`](docs/PDFIUM_DEPS_SOURCES.md)
- [`docs/FFMPEG_RELINKING.md`](docs/FFMPEG_RELINKING.md)
- [`docs/PYDANTIC_CORE_CARGO_SOURCES.md`](docs/PYDANTIC_CORE_CARGO_SOURCES.md)
- [`docs/SPDX_SBOM.md`](docs/SPDX_SBOM.md)
- [`release/README.md`](release/README.md)

パッケージを小さくするために対応ソースを外部URLだけへ移すthin-package方式は、
現状のworkflowでは意図的に無効です。法律専門家が正確な公開URL、保存期間、
提供方法を確認するまでは有効にしません。

### 最終チェック

- [ ] EasySortの完全なGitコミットIDをバイナリパッケージ内に記録する。
- [ ] その完全に一致するクリーンなコミットから、EasySort本体のソースアーカイブを
  生成して公開する。
- [ ] Storeビルドには、バージョンとハッシュを厳密に固定した
  `requirements-windows-store.lock`を使用する。公式ビルドで通常版Windowsの
  ロックファイルに差し替えたり、固定されていない依存関係を解決したりしない。
- [ ] ビルドに使用したすべてのwheelと、そのSHA-256ダイジェストを保存する。
- [ ] パッケージに`WINDOWS-STORE-WHEELHOUSE-MANIFEST.json`を含め、対応する
  検証済みStore用wheelhouseアーカイブとSHA-256をバイナリと一緒に公開する。
- [ ] Store用ソースマニフェストに、`build_profile`が`store-no-heif`であること、
  Store用ロックファイルの正確なSHA-256、および固定パッケージ数を記録させる。
  MSIXのステージング前に、それらを再度検証する。
- [ ] `Third-Party Sources/pydantic-core-cargo/manifest.json`、集約された通知、
  完全に一致するすべてのcrateアーカイブ、および展開されたライセンス資料を
  パッケージに含め、オフラインで検証する。
- [ ] PDFiumの補助依存関係バンドルを保存し、オフラインで検証する。対象には、
  完全に一致するすべてのGitアーカイブとCIPD/GCSのビルド専用ツールアーカイブ、
  変更不能なURLまたは識別子とSHA-256ダイジェスト、依存関係の証跡、
  ライセンスと通知、再ビルド証跡、およびハッシュで関連付けられた置換後の
  `pdfium.dll`を含める。現在検証済みの添付資料は約850 MiBで、展開後の
  再ビルド用ワークスペースは約3.8 GiBである。最終MSIXまたはソースバンドルに
  意図した資料一式が含まれ、PEインベントリとSPDX SBOMが元のwheel内DLLでは
  なく再ビルド済みDLLを示していることを確認する。これらの確認は技術的な
  追跡可能性を確立するものであり、保存した資料が再配布条件または対応する
  ソースの提供義務を満たすかどうかを判断するものではない。
- [ ] このソースリビジョンに対して、保護されたFFmpeg再リンクworkflowを実行する。
  最終証跡、ビルド証跡、準備済み入力の証跡、スモークテスト証跡、および
  再ビルド済みDLLを、新たに生成したStore用ソースバンドルへ添付してから、
  `ffmpeg_relink.py verify-attachment`を実行する。
  `Third-Party Sources/ffmpeg-relink`ディレクトリが欠落、未解決、古い、または
  変更されている場合に、MSIXと公開準備ゲートが拒否することを確認する。
- [ ] `ffmpeg-build-toolchain-archives-not-retained`を解決する。変更不能なUbuntu
  パッケージスナップショット、または推移的依存関係を含む完全に一致するすべての
  `.deb`アーカイブ、SHA-256、対応するソース、および適用されるライセンス資料を
  保存する。OCIベースの固定、インストール済み`dpkg`インベントリ、選択した
  パッケージおよびツールのバージョンだけでは、公開中のUbuntuアーカイブを
  オフラインで再現可能にしたことにはならない。
- [ ] 自動レビュー候補を作成する場合は、
  `.github/workflows/prepare-store-review-candidate.yml`を実行し、同一実行内で
  生成された`STORE-CANDIDATE-HANDOFF.json`を保存する。
  [`docs/STORE_RELEASE_ORCHESTRATION.md`](docs/STORE_RELEASE_ORCHESTRATION.md)に
  従い、別のコミット、workflow実行、実行試行、依存関係プロファイル、または
  成果物インベントリからの証跡を利用側が拒否することを確認する。この未署名の
  候補を、厳格なリリース、署名、WACK、または提出の証跡として扱わない。
- [ ] 最終PyInstallerディレクトリから`WINDOWS-BINARY-INVENTORY.json`を生成する。
  すべての実行ファイル、DLL、OCX、およびPYDについて、インストール済みwheel
  またはPythonランタイム内の厳密なハッシュ由来情報と、確認済みのソース対応が
  あることを確認する。`complete`がfalseのインベントリは公開しない。
  アプリ内の`ucrtbase.dll`、`api-ms-win-core-*.dll`、および
  `api-ms-win-crt-*.dll`は、ファイル名だけを根拠とした由来確認の例外にせず、
  存在しないことを確認する。Windows `10.0.19041.0`以降では、システムUCRTが
  提供される。
- [ ] `windows_numpy_toolchain.json`と`STORE-VCLIBS-EVIDENCE.json`を保存する。
  インベントリが、書き換えられたすべてのNumPyインポートを、固定されたwheel
  メンバーの正確なハッシュへ逆引きできること、プライベートな
  `msvcp140-<hash>.dll`が存在しないこと、およびSPDX SBOMに外部依存関係
  `Microsoft.VCLibs.140.00.UWPDesktop`が記録されていることを確認する。
- [ ] 完全に一致するStore用ロックファイル、wheelhouseマニフェスト、ソース
  バンドル、Gitコミット、および完全なPEインベントリから
  `EASYSORT-SPDX-SBOM.spdx.json`を生成し、オフラインで検証する。その
  SHA-256をリリース証跡とともに保存する。
- [ ] 同梱するコピーレフト構成要素について、完全に一致する対応ソース、すべての
  ライセンス本文、ビルド情報、および必要な再リンク資料を保存する。現在の
  `store-no-heif`では`pillow-heif`とそのネイティブHEIF/HEVCライブラリを実行環境から
  除外する。通常版と共通の`Third-Party Sources/archives/`にはこれらのソースも
  残るため、Store用ロック、生成マニフェストの対象wheel、実際のバイナリを照合する。
  通常版またはHEIF対応版を別途配布する場合は、そのパッケージのリリース証跡の
  一部として、実際に選択した`pillow-heif` wheelから報告されるネイティブ構成
  要素も保存する。
- [ ] これらの第三者資料をバイナリと一緒に公開し、クリーンな環境で各マニフェスト
  のダイジェストを検証する。
- [ ] 必要なソースアーカイブ、ライセンス本文、通知、またはダイジェストが欠けて
  いる場合、リリースを失敗させる。

## 3. プライバシーとローカル処理

### 問い合わせ窓口の選択肢

- **A：専用の無料メール＋GitHub Pages（最安の推奨）**
  EasySort専用の無料メールアドレスを作り、Supportページに掲載します。メール
  アドレス自体は公開されますが、問い合わせ本文は公開Issueと違って非公開です。
  [Outlook.com](https://www.microsoft.com/en-us/microsoft-365/outlook/outlook-email-plan)
  または[Gmailの作成手順](https://support.google.com/mail/answer/56256)を利用できます。
- **B：問い合わせフォーム**
  迷惑メールを減らせますが、フォーム事業者へ個人情報が送信されるため、その
  事業者をPrivacy Policyに追加し、利用規約、保存場所、削除方法を確認する必要が
  あります。公開初期には使用しません。
- **C：独自ドメインのメール**
  見た目と事業継続性は向上しますが有料です。Companyアカウントの事業者確認用
  メールとして必要な場合は取得します。利用者サポートだけならAで開始できます。

Company確認用メールと、利用者向けSupportメールは別の要件です。Microsoftの
Company確認には事業者ドメインと一致する業務用メールが必要になる場合があり、
無料の個人用メールでは代用できません。

Supportページには、最低限次の内容を書きます。`{{PRIVATE_SUPPORT_EMAIL}}`は実際の
専用メールへ置き換えます。

> 個人情報、写真、PDF、未加工のログを公開GitHub Issueへ投稿しないでください。
>
> 問い合わせは`{{PRIVATE_SUPPORT_EMAIL}}`へ送信してください。
>
> ログを添付する前に、氏名、住所、ファイル名、フォルダパスなどを削除してください。
> 通常の回答目安と、問い合わせデータの削除依頼方法をここに記載します。

候補URLは`https://autodesa.github.io/easysort/support/`です。Partner Centerへ
入力する前に、ログアウトしたブラウザで開けることを確認します。

### ローカル処理を確認する方法

1. CIで`tools/audit_local_network_policy.py`を実行し、EasySort本体が許可された
   `127.0.0.1:11434`以外へ接続するコードを含まないことを静的に確認する。
2. クリーンなWindows環境で
   [`docs/LOCAL_ONLY_NETWORK_AUDIT.md`](docs/LOCAL_ONLY_NETWORK_AUDIT.md)の
   手順に従い、実行時ネットワーク記録を取得する。
3. Ollamaのクラウド機能を無効にし、ダウンロード済みローカルモデルを選ぶ。
4. EasySort、Ollama、モデルは別々の製品であるため、EasySortの監査結果だけで
   Ollamaやモデルの通信まで保証しない。
5. `results.csv`、`progress.sqlite3`、ログの保存場所、保持期間、削除手順を
   Privacy Policyと利用ガイドへ記載する。

Microsoftの現行要件は
[Store Policies 10.5 Personal Information](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies#105-personal-information)
で確認します。

### 最終チェック

- [ ] [`PRIVACY.md`](PRIVACY.md)を安定したHTTPS URLで公開し、その正確なURLを
  Partner Centerへ入力する。現在のMicrosoft Storeポリシーでは、Win32製品に
  プライバシーポリシーが必要とされている。
- [ ] 現行のStore契約または適用法令で必要とされる場合、インストール済みアプリ
  内に、容易に見つけられるプライバシーポリシーへのリンクを追加する。
- [ ] 提出前に、`STORE_EULA.md`と`PRIVACY.md`を含む全公開文書で、公開GitHub
  Issueを使う問い合わせ方法を実在する非公開メールまたはSupport URLへ置き換える。
  Pages版にも同じ窓口を反映し、placeholderや公開Issue窓口が残っていないことを
  確認する。
- [ ] パッケージ済みバイナリを基に、EasySortのモデル要求が
  `127.0.0.1:11434`だけに送られ、公開者のテレメトリーまたは広告SDKが含まれて
  いないことを検証する。
- [ ] 完全に一致するパッケージ内ソースアーカイブ、Store用ロックファイル、および
  `LOCAL-NETWORK-POLICY.json`に対して`LOCAL-NETWORK-AUDIT.json`を生成し、
  独立して再検証する。
  [`docs/LOCAL_ONLY_NETWORK_AUDIT.md`](docs/LOCAL_ONLY_NETWORK_AUDIT.md)に
  記載されたクリーンな実機環境での実行時ネットワーク記録を保存する。静的監査は、
  この手動観察の代わりにはならない。
- [ ] Ollamaと選択したモデルは別途インストールされ、それぞれの条件が適用される
  こと、およびローカルのみで動作させるには利用者自身による設定が必要であることを
  開示する。
- [ ] ログ、`results.csv`、および`progress.sqlite3`に個人データが含まれる可能性を
  確認し、削除方法を文書化する。

## 4. MSIXのID、内容、および署名

### 配布方法ごとの選択肢

| 配布方法 | 署名方法 | 追加費用 | EasySortでの選択 |
|---|---|---|---|
| Microsoft Storeだけ | 未署名MSIXを提出。自己署名コピーは試験専用、公開版はStoreが署名 | 0円 | **これを選ぶ** |
| Webサイトから直接配布も行う | Azure Artifact SigningまたはCA発行証明書 | 月額または年額 | 初期は選ばない |
| 開発PCだけで試す | loose layoutはDeveloper Modeで登録、MSIXは自己署名して試験 | 0円 | 開発時のみ |

Microsoft Storeへは、厳格なroundtripを通過した`EasySort-unsigned.msix`を提出します。
自己署名した`EasySort-signed.msix`はWACKとローカルインストール試験だけに使い、
Partner Centerへ提出しません。認定後、Microsoftが公開パッケージへ署名します。
CA発行のコード署名証明書や、その秘密鍵を含む`.pfx`、USBトークン、HSMをStore公開の
ために購入する必要はありません。`.cer`は公開証明書のファイル形式であり、購入物
ではありません。Store外から直接ダウンロードさせる場合だけ、公開信頼された署名を
別途検討します。

- 公式比較：[Code signing options](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options)
- Store用要件：[MSIX app package requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)
- 提出方法：[Upload app packages](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/upload-app-packages)
- 自己署名証明書：[Create a certificate for package signing](https://learn.microsoft.com/en-us/windows/msix/package/create-certificate-package-signing)
- 署名とtimestamp：[Sign an MSIX package](https://learn.microsoft.com/en-us/windows/msix/package/signing-package-overview)

直接配布を将来追加する場合、Microsoft公式比較ではAzure Artifact SigningのBasicが
約US$10／月、CAのOV証明書は一般に年額費用が発生します。価格、利用可能な国、
本人確認条件は変わるため、契約時に
[Azure Artifact Signing](https://azure.microsoft.com/en-us/pricing/details/artifact-signing/)
を確認します。Storeだけで販売する現在は契約しません。

### 隔離したWindowsインスタンスでの手動署名とWindows 11でのWACK

最終工程は[手動署名手順書](docs/MANUAL_SIGNING_RUNBOOK.md)に従います。
`.github/workflows/protected-store-release.yml`は参照専用で、**実行禁止**です。
GitHub runnerはどこにも登録せず、GitHub Environmentも作成しません。公開リポジトリを
ソースの正本とし、署名環境はGitHub Actionsから切り離します。

Microsoftの[Validate your app package locally](https://learn.microsoft.com/en-us/windows/msix/package/packaging-uwp-apps#validate-your-app-package-locally)
によると、Windows App Certification Kit（WACK）は非推奨で、保守も終了しています。
Microsoftは提出前のローカル検証を任意とし、Partner Centerへの提出時に正式な認定を
行います。Windows 11とアクティブな管理者セッションはWACKを実行する場合の環境要件で、
Storeへの提出自体の前提条件ではありません。

**EasySortでは引き続きWACKのPASSを必須とします。** このゲートの削除・省略や
結果の偽装は禁止です。ビルド・署名にはOCIのWindows Server 2022インスタンスを使い、
WACKには事前承認済みのAkio所有のWindows 11 PCを使います。WACKのためにOCIの
インスタンスを再構築・置換したり、有料のWindows 11 VMを新設したりしません。
[Oracle Secure DesktopsのWindows 10/11イメージ](https://docs.oracle.com/en-us/iaas/secure-desktops/windows-image.htm)
はライセンスの持ち込み（BYOL）が必要で、対象外です。

1. 隔離したOCIの一時Windowsインスタンスで、前段の同一run・同一試行の成果物と
   2節の公開コミットを照合する。Partner CenterのIdentity、Publisher、バージョン、
   表示名、発行元表示名、説明、HTTPSのRFC 3161 timestamp URL、および
   `C:\easysort-store-assets`の最終PNG 5点を確認する。
2. 手順書に従い、鍵を作らずに厳格な検証を通過した未署名MSIXを用意する。
   公開コミットから作ったソースZIPのSHA-256とファイル一覧のダイジェスト、
   実行環境・担当者・実行ID、未署名MSIXの名前・SHA-256・サイズを
   `SIGNING-MANIFEST.json`に固定する。AkioがGitHubの外で**公開コミットの完全な
   SHAと署名前のマニフェストのSHA-256の両方**を明示的に承認し、その値を
   `tools/signing_manifest.py record-approval`で記録する。変更時は再承認が必要。
3. 承認を検証して初めて、専用ユーザー`easysort-runner`の`CurrentUser\My`に
   自己署名テスト証明書を作成する。SubjectはPartner Centerの`Publisher`と一字一句
   一致させ、Code Signing EKU、エクスポート不可の秘密鍵、必要最小限のACLを使う。
   thumbprintは証明書の識別にだけ使う。秘密鍵は一切書き出さず、PFXやパスワードを
   リポジトリ、ログ（共有ログを含む）、成果物のいずれにも残さない。
4. 厳格なroundtripを通過し、承認時のハッシュと一致した未署名MSIXから試験用
   コピーを作る。`tools/sign_msix.py`で現在のユーザーのストアを使い、
   `--machine-store`は指定しない。SignToolで署名を検証する。
5. Akio本人がWindows 11 PCのアクティブな管理者セッションで試験コピーに対して
   WACKの`appcert`を実行し、XMLレポートと証跡JSONをインスタンスに戻す。
   Windows Server 2022の結果は受け付けない。インスタンスでインストール試験と
   公開準備の検証を行い、マニフェストを確定して証跡を保管する。
6. 両環境で今回追加したアプリ・参照frameworkと一時的な信頼登録だけを削除し、
   テスト証明書と秘密鍵を削除する。既存の登録を保持したことを確認し、作業用の
   一時インスタンスを廃棄する。

署名によって`AppxSignature.p7x`、Code Integrity catalog、`[Content_Types].xml`の
署名用overrideなどのmetadataが追加されます。論理payloadの同一性を確認します。
自己署名版は**提出前検証専用**です。Partner Centerへの提出やGitHub Releases、
Webサイトでの一般配布は禁止です。インストール試験で一時的に信頼登録が必要な場合、
対象は公開証明書（`.cer`）だけです。

- Windows SDK：[Windows SDK downloads](https://developer.microsoft.com/windows/downloads/windows-sdk/)
- WACK：[Windows App Certification Kit](https://learn.microsoft.com/en-us/windows/uwp/debug-test-perf/windows-app-certification-kit)

timestamp URLにはHTTPSを使います。無料の第三者サービス例は
`https://timestamp.sectigo.com`ですが、Microsoftのサービスではありません。
リリース直前に到達性、RFC 3161応答、提供者の利用条件を再確認してください。
Store公開版はMicrosoftが署名するため、有料timestamp契約は不要です。

### Store認定後に変わるもの

Microsoftの認定処理では、未署名の提出パッケージがMicrosoft証明書で署名されます。
したがって、提出候補とStoreから配布されるパッケージのSHA-256は同一になりません。
次の3組を混同せずに記録します。

1. Partner Centerへアップロードした`EasySort-unsigned.msix`のファイル名、SHA-256、
   identity、roundtrip証跡。
2. 試験だけに使用した`EasySort-signed.msix`のSHA-256、自己署名、WACK、
   インストール試験の証跡。
3. 公開後にStoreから取得した版のファイルまたはインストール済みpackage identity、
   Microsoft署名、バージョン、取得できる場合はSHA-256。

認定は最大3営業日かかる場合があります。公開後にもStore版を別のクリーンなWindows
環境へインストールして起動確認します。
[App certification process](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-certification-process)
を参照してください。

### 最終チェック

- [ ] [`docs/STORE_CODEC_PROFILE.md`](docs/STORE_CODEC_PROFILE.md)に記載された
  `store-no-heif`プロファイルを使用し、`pillow-heif`、libheif、libde265、および
  x265が実行環境に存在しないことを示すWindows CIの成功証跡を保存する。将来HEIC/HEIF
  を再び有効にする場合は、事前に特許およびライセンスについて別途書面で確認する。
- [ ] Partner Centerで製品名を予約し、割り当てられたPackage Identity Name、
  Publisher、およびPublisher Display NameをMSIXマニフェストへ正確に転記する。
- [ ] パッケージのバージョンがStoreへの提出内容およびリリースタグと一致することを
  確認する。
- [ ] テスト済みの`dist/EasySort`ディレクトリからMSIXをビルドし、GPL通知、
  ソース入手手順、Worker実行ファイル、PDFiumファイル、または必要な同梱
  ランタイムライブラリを省略しない。アプリ内UCRTおよびAPI-setフォワーダー
  （`ucrtbase.dll`、`api-ms-win-core-*.dll`、`api-ms-win-crt-*.dll`）は意図的に
  除外する。マニフェストが要求するWindows `10.0.19041.0`以降では、システム
  UCRTがサポート対象のランタイムとなる。最終Storeプロファイル検証が、それらを
  再度同梱した場合に拒否することを確認する。
- [ ] Akio本人がWindows 11 PCでWindows App Certification Kitを実行する。
  サポート対象のクリーンなWindows実機でインストール／アンインストールを試験する。
- [ ] レビュー候補については、未署名MSIXのroundtripに成功したレイアウトを保存し、
  Developer Modeがすでに有効であることを確認したうえで、証明書を信頼済みに
  追加したりAppxポリシーを変更したりせずにマニフェストを登録する。実行中の
  アプリケーションが`IsDevelopmentMode=true`および`SignatureKind=None`を
  報告することを確認する。解決されたx64 VCLibsランタイムについて、Microsoftの
  正確なIDとパッケージファミリー、バージョン14.0.33321.0以降、
  `IsDevelopmentMode=false`、および`SignatureKind=Store`を確認する。
  パッケージコンテキストで
  `EasySortWorker.exe --numpy-vclibs-smoke-test --require-store-framework`を実行する。
  NumPyの行列演算とFFTが成功し、読み込まれた`msvcp140.dll`のパス、SHA-256、
  サイズが実際のframeworkの場所と一致することを示すログを保存する。参照
  バージョンが解決された場合はポリシーで固定したDLLバイト列を必須とする。
  より新しいStore署名済みバージョンの場合は、参照バイト列と同一であるとは
  主張せず、観測したランタイムのハッシュとサイズを保存する。
  `INSTALLED-MSIX-VCLIBS-SMOKE.json`、そのログ、固定された参照Appx、2つの
  開発用MSIXファイル、および生成されたソースマニフェスト解決添付資料を保存して
  再検証する。それらのリポジトリ、ソースコミット、workflow実行と試行、
  パッケージ、Worker、変換、インベントリ、ランタイム、およびframeworkの各
  ハッシュがすべて一致することを確認する。署名済み開発用コピーはSignToolの
  整合性検証だけに使用され、信頼済みにはならず、インストールもされなかったことを
  確認する。CIが、展開登録とレイアウト、この実行で追加した参照frameworkだけ、
  および一時証明書を削除し、互換性のある既存frameworkを削除または
  ダウングレードしていないことを確認する。
- [ ] これとは別に、隔離したOCIのWindowsインスタンスで、厳格な未署名MSIXから派生し、
  論理payloadが同じで検証済み署名metadataだけが異なる自己署名試験コピーを
  インストールし、パッケージコンテキストでVCLibsスモークテストを再実行する。
  `tools/store_signed_install_smoke.py`の`record`と`verify`に
  `--signing-manifest`を指定し、公開リポジトリ、公開コミット、手動実行の
  `execution_id`が一致することを確認する。
  `SIGNED-MSIX-INSTALLED-VCLIBS-SMOKE.json`、
  `signed-msix-installed-vclibs-smoke.log`、および固定された参照Appxを保存する。
  それらが、試験コピーの署名済みパッケージハッシュ、Storeで認証された解決済み
  ランタイム、読み込まれたランタイムのパス・ハッシュ・サイズ、および署名証跡に
  関連付けられていることを確認する。オフラインでのサイドロード時にVCLibsが
  不足した場合は、インストールの問題として以下のアプリの動作確認と分けて記録する。
- [ ] 同じ試験コピーをインストールした後、削除する前に、署名済みMSIX内の`AppxManifest.xml`
  とインストール済みアプリの照合（`final_manifest`）、GUIの起動（`launch`）、
  Ollama未導入時の案内（`ollama_guidance`）、実際のローカルモデルでの処理
  （`real_model`）を個別に実施し、4件の証跡を保存する。テンプレートは使わない。
  各結果と証跡のSHA-256、さらに`final_manifest`のXMLと署名済みMSIXの各SHA-256を
  マニフェスト確定時に照合する。試験後はこの実行で追加したアプリと参照frameworkだけを
  削除し、既存のframeworkを削除またはダウングレードしていないことを確認する。
- [ ] Store専用の最安構成では、無料の自己署名証明書を提出前検証だけに使用し、
  厳格なroundtripを通過した未署名MSIXをPartner Centerへ提出し、公開版の署名は
  Microsoft Storeに任せる。証明書の秘密鍵とパスワードは
  リポジトリおよびログへ保存しない。Store外でも直接配布する場合だけ、保護された
  CI secretまたはマネージド署名サービスを別途使用する。
- [ ] [手動署名手順書](docs/MANUAL_SIGNING_RUNBOOK.md)に従い、同一run・同一試行の
  完全な`dist/EasySort`ツリー、CPython、Store用wheelhouseを取得する。転送用
  SHA-256サイドカー、コミット済みランタイムマニフェスト、Store用ロックファイルを
  照合し、最終工程の各ツールをオフラインで構築したハッシュ固定環境で実行する。
- [ ] 公開コミットの完全なSHAと署名前のマニフェストのSHA-256がAkioの外部承認記録、
  `SIGNING-MANIFEST.json`の`approved_public_commit`と`approved_manifest_sha256`に
  一致することを確認する。承認記録の検証後に限り、上記条件のテスト証明書を作成する。
- [ ] 昇格ゲートが未解決のソースブロッカーをすべて拒否することを確認する。
  Partner Centerの正確なIdentity、Publisher、バージョン、表示名、説明、最終PNG 5点で
  厳格なroundtripを実行し、未署名内容を独立して再検証する。開発用IDや仮画像を
  拒否し、署名によって論理payloadが変わっていないことを確認する。
- [ ] 未署名MSIXとSignToolで検証した試験コピーの各SHA-256を結ぶ署名証跡を保存する。
  Windows 11から戻ったWACK証跡の署名済みMSIXとXMLレポートの名前・SHA-256・サイズが
  それぞれの実ファイルと一致し、XMLがPASSで、マニフェストの`signed_msix`と
  `wack`の記録にも一致することを確認する。
- [ ] インスタンスで`tools/release_readiness.py`に手順書の対象バンドル、
  `--signing-manifest artifacts/SIGNING-MANIFEST.json`、`--require-automated`を
  指定し、SignToolの実行と返却されたWACK証跡の検証に成功することを確認する。
  `release-readiness.json`で`automated_ready: true`、全人手ゲートが
  `manual_required`、`ready_for_public_store_release: false`であることを確認する。
  マニフェストを確定・再検証して証跡を保存し、証明書と一時的な信頼登録を削除して
  インスタンスを廃棄する。
- [ ] アップロード前に、提出用の`EasySort-unsigned.msix`についてパッケージID、
  アーキテクチャ、capabilities、Publisher、およびroundtrip証跡を確認し、
  アップロードする正確な未署名ファイルのSHA-256を記録する。このハッシュについて
  Akioから別途提出の承認を得る。自己署名した試験用の`EasySort-signed.msix`を
  誤って選ばない。
- [ ] Store公開後、Microsoftが署名した公開版をクリーンなWindows環境へ
  インストールし、identity、Publisher、バージョン、Microsoft署名、起動、
  ローカルモデル接続を再確認する。Store packageファイルを取得できる場合は
  提出候補とは別のSHA-256を保存し、取得できない場合はインストール済みpackage
  identity、バージョン、署名情報を保存する。

## 5. 製品掲載情報と第三者

### Partner Centerまたは商品説明へ掲載する値

| 値 | 取得元 | Partner Centerでの掲載先・注意 |
|---|---|---|
| Product name | Partner Centerで予約した名前 | 仮名ではなく予約後の値を使う |
| Package Identity Name | Product identity画面 | 手入力で推測しない |
| Publisher | Product identity画面 | 証明書Subjectと完全一致させる |
| Publisher display name | Company確認済み表示名 | 商号・表示権を確認する |
| Version | MSIXとリリースタグ | 例：MSIX `1.0.0.0`、タグ`v1.0.0` |
| Description | `docs/STORE_LISTING_DRAFT.md` | `{{...}}`をすべて置換し、URLは入れない |
| Privacy URL | 公開済みGitHub Pages | **Properties → Support info → Privacy policy URL** |
| Support contact | 公開済みSupportページ／専用メール | **Properties → Support info**の指定欄 |
| Website | 公開済みPagesトップ | **Properties → Support info → Website**。EULA・source・第三者資料へリンク |
| Additional license terms | `STORE_EULA.md` | **Store listings → Additional license terms**へ現行欄に合う形で入力 |
| Source/third-party URL | 同じ版のGitHub Release | Websiteの公開landing pageから認証なしで到達可能にする |

- 商品ページ編集：[Add and edit Store listing info](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/add-and-edit-store-listing-info)
- Support情報：[Enter app properties - Support info](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/enter-app-properties#support-info)
- 提出項目：[Create an app submission](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/create-app-submission#store-listings)
- 画像要件：[Screenshots and images](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/screenshots-and-images)

Microsoftの現行案内は、DescriptionへURLを入れず、Privacy、Website、Supportの
指定欄を使うよう求めています。WebsiteにはEasySortの公開landing pageを設定し、
そこからEULA、同じ版のsource、第三者資料へ到達できるようにします。EULAは
Additional license termsへ入力します。**Submission options → Notes for certification**
にも審査用URLを再掲できますが、このメモは利用者向け公開場所の代わりにはなりません。
公開後の商品ページから実際に辿れることをログアウト状態で確認します。

### 画像を無料で作る方法

最初の公開では、有料の動画や宣伝画像を作らず、実際のアプリ画面を4枚撮影します。
Microsoftの現行要件ではデスクトップ用スクリーンショットは最低1枚、PNG、
1366×768以上、1枚50 MB以下で、最大10枚です。Microsoftは4枚以上を推奨して
います。寸法と枚数は変更される可能性があるため、提出画面でも再確認します。

- 画面撮影：[Windows Snipping Tool](https://support.microsoft.com/en-us/windows/apps/use-snipping-tool-to-capture-screenshots)
- 簡単な加工：[Microsoft Paint](https://www.microsoft.com/en-us/windows/paint)
- ロゴのベクター編集：[Inkscape](https://inkscape.org/)

スクリーンショットには、実在する私的な写真、氏名、住所、ファイルパス、メール、
ライセンスキーを表示しません。サンプル用に自作した架空データだけを使います。

このリポジトリのMSIXには、次の最終PNG 5点が必要です。すべて自作し、編集元
ファイルと作成日を権利証跡として保存します。

- `StoreLogo.png`：50×50
- `Square44x44Logo.png`：44×44
- `Square150x150Logo.png`：150×150
- `Wide310x150Logo.png`：310×150
- `Square310x310Logo.png`：310×310

最安構成では独自ドメイン、外注デザイン、stock素材、動画trailerを使いません。
無料素材でもライセンス確認が必要になるため、単純な自作ロゴが最も安全です。

### 最終チェック

- [ ] 有料公開前に、Partner CenterのPayout and tax profileへ支払先口座と必要な
  税務情報を登録し、検証済みまたはMicrosoftが要求する完了状態であることを確認する。
  販売主体、口座名義、税務profileの主体が矛盾していないことも確認する。
- [ ] [`docs/STORE_LISTING_DRAFT.md`](docs/STORE_LISTING_DRAFT.md)を確認して
  ローカライズし、すべての`{{...}}`トークンを置き換える。現在のPartner Centerの
  項目名、文字数制限、検索語句の規則、およびスクリーンショット要件を再確認する。
- [ ] Ollamaが必要だが別途提供されることを記載する。Ollama、モデルの作者、
  Microsoft、またはコーデックプロジェクトがEasySortを推奨または承認していると
  受け取られる表現を使用しない。
- [ ] 商品ページから、公開ソース、アプリ固有のStore利用条件、プライバシー
  ポリシー、サポート窓口、および第三者ソース資料へリンクする。
- [ ] 公開者が必要な権利を持つ名称、アイコン、スクリーンショット、モデルへの言及、
  およびその他の素材だけを使用する。
- [ ] サポート対象のWindowsバージョン、CPU、メモリ、ディスク、GPU要件、モデルの
  ダウンロードサイズ、およびローカル処理の制限を正確に文書化する。
- [ ] Storeでの支払いは、公式配布と更新の利便性を購入するものであり、GPLによる
  再配布の権利をなくすものではないことを説明する。

## 6. 法務、特許、および運用上の最終承認

### 費用を抑える選択

| 選択肢 | 費用・影響 | 推奨 |
|---|---|---|
| `store-no-heif`を維持 | 同梱HEIF stackのライセンス・特許調査範囲を縮小 | **選ぶ** |
| HEIC/HEIFを再び有効化 | x265等の許諾・特許調査が増える | 選ばない |
| 動画機能を外す | codec調査は減るが機能と開発時間を失う | 将来の代替案 |
| PDF機能を外す | PDFium資料の論点は減るが主要機能を失う | 将来の代替案 |
| 現在の正確な構成だけ限定相談 | 専門家の確認範囲を狭められる | **選ぶ** |

`store-no-heif`は`pillow-heif`、libheif、libde265、x265をStore版の実行環境から除外します。
ただし、OpenCVのFFmpegプラグインにH.264/HEVC等の動画decoderが含まれる可能性が
あるため、codec特許の最終確認自体は省略できません。

### 無料で先に整理すること

1. Store版の完全なPEインベントリ、FFmpeg configure情報、codec一覧を確定する。
2. 実行環境に`pillow-heif`、libheif、libde265、x265がないことを示すCI証跡を保存する。
3. GPL/LGPL本文、正確な対応ソース、差分、ビルド手順、relink資料、SHA-256、SBOMを
   1つのリリース記録へ整理する。
4. PDFiumの約850 MiBの正確な資料、各ライセンス、CIPD/GCS URL、ハッシュを一覧に
   する。
5. 販売主体、販売地域、価格、決済方法、サポート方法を決める。
6. 商標を[J-PlatPat](https://www.j-platpat.inpit.go.jp/)で無料検索する。
7. 日本で販売する場合は、消費者庁の
   [通信販売のルール](https://www.no-trouble.caa.go.jp/what/mailorder/)を確認する。

ライセンスの一次資料は次を使用します。

- [GNU GPL v3](https://www.gnu.org/licenses/gpl-3.0.html)
- [GPLで有料販売できるか](https://www.gnu.org/licenses/gpl-faq.html#DoesTheGPLAllowMoney)
- [対応ソースを一緒に配布する方法](https://www.gnu.org/licenses/gpl-faq.html#DistributeWithSource)
- [Selling Free Software](https://www.gnu.org/philosophy/selling.html)
- [GNU LGPL v2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html)
- [FFmpeg Legal](https://ffmpeg.org/legal.html)
- [PDFium LICENSE](https://pdfium.googlesource.com/pdfium/+/refs/heads/main/LICENSE)

GPL自体は、著作権者へ支払うroyaltyを要求しません。最も単純な方法は、対応ソースを
バイナリと同時に無料公開し、MSIX内にも`EasySort-Source.zip`、GPL本文、
`BUILD-INFO.txt`を残すことです。ただし、hosting、資料作成、保守、法務確認には
費用が生じる場合があります。別の書面によるsource offerだけに依存しません。

HEVC関連では、次のURLを公式情報を探す出発点として使用します。Via LA programは
買収・移管の発表があるため、提出直前に現在の運営主体、適用program/pool、契約、
料率を各公式窓口へ確認します。過去の料率をチェックリストへ固定値として
転記しません。

- [Via LA HEVC/VVC program](https://www.via-la.com/licensing-programs/hevc-vvc/)
- [HEVC/VVC program acquisition announcement](https://www.via-la.com/access-advance-and-via-licensing-alliance-announce-hevc-vvc-program-acquisition/)
- [Access Advance HEVC royalty rates](https://accessadvance.com/hevc-advance-patent-pool-detailed-royalty-rates/)

### 有料相談を最小限にする方法

日本で相談する場合は、いきなりリポジトリ全体の有料調査を依頼せず、次の順に
論点を絞ります。

1. [INPIT 知財総合支援窓口](https://chizai-portal.inpit.go.jp/)または
   [日本弁理士会の無料知財相談](https://www.jpaa.or.jp/free_consultation/)へ、
   codec構成、予定販売国、ファイルハッシュ、5問を持参して無料の初期相談をする。
2. 税務は[日本税理士会連合会の相談窓口](https://www.nichizeiren.or.jp/consultation/)
   から地域の窓口を確認し、販売主体、Microsoftからの入金、消費税・所得税／法人税、
   海外販売で追加確認が必要な点だけを整理する。
3. 書面の最終判断が必要な未解決項目だけ、
   [日弁連「弁護士の見つけ方」](https://www.nichibenren.or.jp/legal_advice/search/)
   などから知財・IT・国際取引を扱う専門家へ、固定料金の見積りを依頼する。

無料相談は論点と依頼範囲を縮めるための入口であり、Store公開に必要な書面回答や、
各国でのpatent clearance・税務判断を自動的に満たすものではありません。

リポジトリ全体を漠然と依頼せず、販売地域と正確なファイルハッシュを添えて、次の
5問だけについて固定料金の書面回答を依頼します。

1. `STORE_EULA.md`とGPLの改変・再配布権がMicrosoft Store条項と両立するか。
2. 現在の静的FFmpeg再リンク資料がLGPL要件を満たすか。
3. 正確なPDFium CIPD/GCSアーカイブを再配布でき、通知と対応ソースが十分か。
4. 正確なOpenCV FFmpegプラグインのcodec特許について、予定する販売国で追加許諾が
   必要か。
5. `PRIVACY.md`、問い合わせ方法、Microsoft commerce、価格表示が、予定する販売国の
   プライバシー・消費者法・税務要件を満たすか。

回答には、対象コミット、MSIXのSHA-256、FFmpeg/PDFium資料のハッシュ、販売国、
価格、回答日を記録してもらいます。構成や販売国を変えた場合は、その差分だけを
追加確認します。無料資料、AI回答、自動テストは、この最終判断の代わりには
なりません。

### 最終チェック

- [ ] アップロード直前に、その時点で最新のMicrosoft Store Policies
  （Microsoft Storeポリシー）、App Developer Agreement（アプリ開発者契約）、
  Usage Rules（使用規則）、およびPartner Centerの提出画面を再確認する。
- [ ] 配布対象となるすべての国または地域について、出荷するパッケージに含まれる
  デコードコードとエンコードコードの両方を対象に、HEVC/HEIFの特許分析を完了する。
- [ ] [`docs/HEVC_PATENT_REVIEW.md`](docs/HEVC_PATENT_REVIEW.md)に記録された
  すべての一般公開ゲートを解決し、ライセンサーまたは適切な資格を持つ法律専門家
  からの書面回答を非公開のリリース記録へ保存する。
- [ ] 公開者に適用されるパテントプール、直接ライセンサー、輸出規制、消費者法、
  税務、およびプライバシー上の義務をすべて解決する。GPLへの準拠だけで特許
  ライセンスの問題が解決されるわけではない。
- [ ] 最終EULA、プライバシーポリシー、商標の扱い、第三者通知、ソース提供の申出、
  および特許に関する結論について、適切な資格を持つ法律専門家の確認を受ける。
- [ ] その法務確認の独立した項目として、リリースに同梱する完全に一致するPDFium
  CIPD/GCSビルド専用ツールアーカイブ（現在検証済みの完全な添付資料は約850 MiB）
  のそれぞれについて、再配布条件、適用されるライセンスと通知、および対応する
  ソースまたはソース提供の申出の手段が十分かどうかを確認する。完全に一致する
  アーカイブのハッシュと配布予定国について、人による結論を記録する。
  PDFium資料、再ビルド、DLL置換、PEインベントリ、またはSBOMの検証に成功した
  ことを、法務上の承認として
  扱わない。
- [ ] 必要なサポートおよびコンプライアンス期間にわたり、Partner Centerへ提出した
  未署名MSIX、自己署名した試験コピーと証跡、取得可能な場合はMicrosoft署名済み
  Store package（取得できなければインストール済みidentity・署名情報）を区別して
  保存する。利用可能な場合はシンボル、ビルドログ、ロックファイル、wheel、
  ソースアーカイブ、ライセンスバンドル、チェックサム、Store提出文、および認証
  結果も保存する。

## 7. 公開当日の順序

次の順序を変えず、各手順の担当者、日時、対象コミット、結果をリリース記録へ
残します。

1. mainの対象コミットがクリーンで、すべての通常CIが成功していることを確認する。
2. 1節のGit履歴全体の監査を完了し、見つかったcredentialを失効・再発行した後、
   リポジトリをpublicへ変更する。ログアウトしたブラウザとクリーンなcloneで、
   意図したファイルだけが公開されていることを再確認する。
3. 提出バージョンのタグを作成する。MSIX `1.0.0.0`なら、Gitタグは例として
   `v1.0.0`を使用し、両者の対応を`BUILD-INFO.txt`へ記録する。
4. **Actions → Prepare Store automated review candidate → Run workflow**から、
   3で作成したタグと同じrefを指定して実行する。runのcommit SHAがタグと一致し、
   同一run証跡であることを確認する。development candidateは提出しない。
5. 最終Company情報、検証済みPayout and tax profile、Identity、Publisher、価格、
   販売地域、画像5点、スクリーンショット、Support窓口をもう一度照合する。
6. 4の同一run・同一試行の成果物を使い、[手動署名手順書](docs/MANUAL_SIGNING_RUNBOOK.md)
   に従う。Akioが公開タグの完全なコミットSHAと署名前のマニフェストのSHA-256を
   承認した記録を検証し、試験署名、Windows 11でのWACK、インストール試験を行う。
7. `release-readiness.json`で自動12ゲートが成功し、人手6ゲートが別途記録されて
   いることを確認する。`ready_for_public_store_release: false`は、ツールが人間の
   公開判断を代行しないための意図した値である。
8. アップロードする`EasySort-unsigned.msix`のファイル名、サイズ、SHA-256、
   identity、roundtrip証跡と、別ファイルである自己署名試験コピーの署名、
   WACK PASSを2人または別の確認手段で照合する。
9. GitHub PagesのPrivacy、EULA、Supportを公開し、ログアウトしたブラウザで
   内容と到達性を確認する。
10. GitHub Releaseをdraftで作り、最終工程で検証済みの正確なソース、第三者資料、
    wheelhouse、SBOM、公開用マニフェスト、`SHA256SUMS.txt`をアップロードする。
11. draft内の全assetを別のクリーンなフォルダへダウンロードし、ファイル名、容量、
    SHA-256が保存した証跡と一致することを確認する。
12. GitHub Releaseを公開する。公開後、ログアウトしたブラウザでReleaseと全assetを
    開き、404、認証要求、権限要求が1つでもあれば提出しない。
13. AkioがそのSHA-256について別途提出を承認した同じ版の`EasySort-unsigned.msix`だけを
    Partner Centerへアップロードする。
    自己署名した`EasySort-signed.msix`を選ばない。
14. Store認定結果、提出文、価格、地域、スクリーンショット、公開URLを保存する。
15. 公開後、Storeから実際にインストールし、Microsoft署名、identity、バージョン、
    起動、Ollama接続、アンインストールを確認する。Store版のハッシュまたは
    インストール済みpackage情報を、提出候補とは別に保存する。

認定に失敗した場合は、提出済みファイルをその場で手直しして証跡を流用しません。
修正コミット、新しいタグまたはバージョン、新しいビルド、すべてのハッシュ、WACK、
公開資料を一組として作り直します。

## このチェックリストで参照したMicrosoft公式資料

- [Partner Center開発者アカウントの開設](https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/open-a-developer-account)：
  新しい登録経路ではIndividualとCompanyの登録料が無料であること、収益目的の
  独立開発者はCompanyの対象であること、事業者確認条件を2026年11月16日に確認。
- [Code signing options](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options)および
  [MSIX app package requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)：
  Store提出のMSIXはMicrosoftが認定後に無料で署名し、既存署名がある場合は置き換え、
  直接配布用の有料証明書が
  Store専用配布には不要であることを2026年11月16日に確認。
- [Choice of commerce platform](https://learn.microsoft.com/en-us/windows/apps/publish/get-started#choice-of-commerce-platform)：
  非ゲームアプリのMicrosoft commerce手数料と、自前commerceの選択肢を
  2026年11月16日に確認。
- [App certification process](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-certification-process)：
  security、technical、content complianceの検査、WACK、認定に要する期間の目安を
  2026年11月16日に確認。
- [Microsoft Store App Developer Agreement（Microsoft Storeアプリ開発者契約）](https://go.microsoft.com/fwlink/?linkid=528905)：
  バージョン8.11、2026年3月17日公開、2026年4月17日発効。関連する規定には、
  section 4(c)（FOSSに関する責任とソースの提供）、section 4(h)（プライバシー）、
  section 4(i)（顧客向け独自ライセンス）、およびExhibit G（Microsoft標準
  アプリケーションライセンス条項）が含まれる。
- [Microsoft Store Policies（Microsoft Storeポリシー）](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)：
  バージョン7.20、2026年9月15日公開、2026年10月22日発効。関連する規定には、
  section 10.1（安全性）、section 10.5（個人情報）、およびsection 11.2
  （第三者の権利）が含まれる。
- [Microsoft Usage Rules（Microsoft使用規則）](https://go.microsoft.com/fwlink/p/?LinkId=723143)：
  App Developer Agreementのsection 4(i)から参照されている。

Microsoftは、このリポジトリを変更することなく、これらの文書やPartner Centerの
動作を更新する場合があります。上記の日付とバージョン番号は、2026年11月16日に
行った確認の証跡であり、これらの条件が現在も有効であることを保証するものでは
ありません。このチェックリストは技術的なコンプライアンスを補助するものであり、
法的助言ではありません。
