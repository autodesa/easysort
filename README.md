# EasySort

**English** | [日本語](README.ja.md) | [简体中文](README.zh-CN.md)

## Table of contents

- [1. Features](#section-1)
  - [Why use this software?](#benefits)
  - [Features shared by the packaged app and source tools](#features-common)
  - [Pattern A: Packaged GUI app](#features-pattern-a)
  - [Pattern B: Source and PowerShell](#features-pattern-b)
- [2. Destination layout](#section-2)
- [3. Requirements and first-time setup](#section-3)
  - [Pattern A: Packaged app for general users](#setup-pattern-a)
  - [Pattern B: Developer setup from source](#setup-pattern-b)
- [4. Usage](#section-4)
  - [Pattern A: Packaged GUI app](#usage-pattern-a)
  - [Pattern B: Source and PowerShell](#usage-pattern-b)
- [5. Command-line options](#section-5)
- [6. Supported formats](#section-6)
- [7. How the year is selected](#section-7)
- [8. Resume and rerun behavior](#section-8)
- [9. Management files](#section-9)
- [10. Safety and limitations](#section-10)
- [11. Troubleshooting](#section-11)
- [12. License](#section-12)

EasySort is a Windows app that recursively finds and organizes **photos, videos, and PDFs** using a local vision model served by Ollama. Each year has separate folders for photos, videos, and PDFs. At a newly prepared destination, all three formats share the same fixed Documents tree. The packaged Windows release includes its application runtime, so general users launch `EasySort.exe` without installing Python, creating a virtual environment, opening a BAT file, or entering PowerShell commands.

Source files are never moved or deleted. The app **copies** them into the destination, detects byte-for-byte duplicates with SHA-256, and keeps one managed copy of identical content in each selected category. It is designed for collections of roughly 10,000 files and stores progress in SQLite so an interrupted run can resume.

> **Note:** The command-line source remains available for developers. Classification quality and speed depend on the model, hardware, and file contents. Always review sensitive categories such as identity documents and login information because AI classification can be wrong.

<a id="section-1"></a>

## 1. Features

<a id="benefits"></a>

### Why use this software?

When you disable Ollama Cloud during setup and select a local model stored on your PC, this app classifies photos, videos, and PDFs by communicating only with Ollama on your computer (`127.0.0.1:11434`). It can organize folders without uploading the contents of the files being organized to an external AI service. This reduces the risk of private files being exposed, retained, or reused as a result of external transmission.

To keep processing local, follow [Section 3](#section-3) to disable Ollama Cloud and use a local model. Choose local source and destination folders that are not synchronized by OneDrive or another cloud service. An internet connection is still required to download the packaged app, Ollama, and the model. See [Section 10](#section-10) for access-control and storage precautions.

<a id="features-common"></a>

### Features shared by the packaged app and source tools

- Choose a source drive or folder and a destination for the organized copies
- Search subfolders recursively without following symbolic links or Windows junctions
- Ignore macOS `._*` AppleDouble files and `__MACOSX` metadata folders
- Exclude the destination tree from scanning, including when it is inside the source drive
- Choose English, Japanese, or Simplified Chinese category, subcategory, and unsorted-folder names
- Classify images, videos, and PDFs with a local Ollama model
- Verify the Ollama connection, model availability, and vision capability before processing
- Sort photos and screenshots into seven fixed top-level categories, with a separate set of seven for videos
- Copy photos into **year / Photos / category path**, videos into **year / Videos / category path**, and PDFs into **year / PDF / Documents / category path**
- Save a verified copy of a stable file that fails sorting in the localized **Unsorted Files** folder for its type and year
- Classify identical photos, videos, or PDFs once and record each duplicate source against the same copies
- Store progress in SQLite and skip completed files when a run is resumed
- Export results to `results.csv`
- Update management files atomically and prevent two processes from using the same destination simultaneously

<a id="features-pattern-a"></a>

### Pattern A: Packaged GUI app

- Start `EasySort.exe` directly; no separate Python installation, virtual environment, BAT file, or PowerShell command is required
- Switch the GUI text among Japanese, English, and Simplified Chinese
- Choose the source, destination, Ollama model, and folder language on screen
- Prepare categories, start or stop sorting, and open the destination from the GUI
- Review processing messages in the app, save a troubleshooting log, or open the local log folder

<a id="features-pattern-b"></a>

### Pattern B: Source and PowerShell (developers)

- Specify the source and destination directly with `--source` and `--dest`
- Select the Ollama model and folder language with `--model` and `--folder-language`
- Run category preparation and sorting separately with `--prepare` and `--run`
- See [Section 5](#section-5) for every command-line option

<a id="section-2"></a>

## 2. Destination layout

A destination using English folder names might contain the following copies.

```text
E:\Organized Files\
├── 2025\
│   └── Photos\
│       ├── Scenery\
│       │   └── Uncategorized\
│       └── Objects & Products\
│           └── Books\
├── 2026\
│   ├── Photos\
│   │   └── Documents\
│   │       ├── Contracts\
│   │       │   └── Housing\
│   │       └── Tickets\
│   │           └── Transport\
│   ├── PDF\
│   │   └── Documents\
│   │       ├── Contracts\
│   │       │   └── Housing\
│   │       │       └── home_lease_identifier_SHA256.pdf
│   │       └── Housing & Moving\
│   │           └── moving_instructions_identifier_SHA256.pdf
│   └── Videos\
│       ├── People\
│       │   └── Narration\
│       └── Unsorted Files\
│           └── unreadable_video_identifier_SHA256.mp4
├── categories.json
├── video_categories.json
├── progress.sqlite3
├── results.csv
├── .sort_photos_ai.lock
└── .sort_photos_ai_trash\
```

Each photo, video, or PDF goes under the most specific matching category. When no subcategory matches, its path always ends with `Uncategorized` (Japanese `未分類`, Simplified Chinese `未分类`), as in `Documents/Uncategorized` or `Scenery/Uncategorized`. The same rule applies to a second placement. A home lease that also serves as an invoice and contains no login credentials can appear under both `Documents/Contracts/Housing` and `Documents/Money & Stocks/Receipts, Invoices & Statements`.

New photo destinations have seven categories under `Photos`. They are `Scenery`, `People`, `Objects & Products`, `Sports`, `Entertainment`, `Documents`, and `Other`. Photos of food (including medicated throat lozenges) and photos of someone preparing food go under `Objects & Products/Food`. If a person fills a large share of a cooking photo, use `People`. Medicines go under `Objects & Products/Medicine`.

New video destinations have seven categories under `Videos`. They are `Sports`, `Scenery`, `Objects`, `People`, `Entertainment`, `Documents`, and `Other`. Video `Objects` shares its subcategories with photo `Objects & Products`. Videos of food preparation, finished dishes, or food products go under `Videos/Objects/Food`. When a video focuses on the cooking process, including in a home recording, a cook filling a large share of the frame goes under `Videos/People`. If the frames mostly show a presenter explaining to the camera with little cooking visible, the video goes under `Videos/People/Narration`.

At a newly prepared destination, photos, videos, and PDFs share the entire `Documents` tree. Its categories are `Contracts`, `Login Information`, `Qualifications & Diplomas`, `Identity Documents`, `Self-Improvement`, `Medical & Health`, `Taxes & Government`, `Money & Stocks`, `Messages & SNS`, `Travel & Leisure`, `Tickets`, `Housing & Moving`, `Work & Business`, `Finance & Insurance`, `Salary & Income`, `Vehicles & Transport`, `Purchases & Products`, `Family & Life`, `Settings`, and `Entertainment`.

EasySort classifies documents, notes, articles, notices, and chats by the topic of the readable text, even when the sampled frames show a static screen. A chat discussing stock prices goes to `Documents/Money & Stocks/Uncategorized`. If a chat or message has no clear topic, or its topic matches no document subject, it goes to `Documents/Messages & SNS`. A chat arranging dinner goes there. Screenshots and recordings of programs and games are classified by what they show. Subtitles alone do not make a program a document. A recorded cooking show focused on the dishes goes under `Objects/Food`. A close-up of a musician, including their hands while playing, goes under `People/Uncategorized` when the performer is the subject. If the instrument itself is the subject, use the matching object category.

- Any document showing login credentials goes under `Documents/Login Information` first. This includes contracts, identity documents, and tax notices. Other contracts go first under `Documents/Contracts`. Home purchase and lease agreements go under `Housing`. A mortgage or home-loan agreement goes under `Finance & Loans`. Passports, IDs, health insurance cards, and patient cards go under `Identity Documents`. Both contracts and identity documents take priority over `Qualifications & Diplomas`, which covers qualification certificates, diplomas, completion certificates, and awards.
- Receipts, invoices, utility bills, and statements issued by securities or brokerage firms go under `Documents/Money & Stocks/Receipts, Invoices & Statements`. Other stock-related documents go under `Money & Stocks`. A bank statement listing stock holdings goes under `Finance & Insurance` because the issuer determines how statements are filed. Statements issued by banks, insurers, or credit card companies, other bank and insurance documents, and paid tax stubs go under `Finance & Insurance`. Payslips and wage withholding slips go under `Salary & Income`. Prescriptions and checkup results go under `Medical & Health`. Tax returns and notices issued by national or local governments go under `Taxes & Government`. A tax or government notice that doubles as a payment slip goes under `Taxes & Government` unless it displays login credentials. A property tax notice with a login ID goes under `Documents/Login Information` first.
- Moving guides go under `Housing & Moving`. Proposals, meeting agendas, and administrative notices from private employers go under `Work & Business`. School notices and local paperwork that fit no more specific category go under `Family & Life`.
- Itineraries, travel plans and schedules, and reservation details such as hotel booking confirmations go under `Documents/Travel & Leisure`. Boarding passes and train tickets go under `Documents/Tickets/Transport`, and event tickets go under `Documents/Tickets/Events` when the ticket is the subject, including at the venue.
- A screenshot, recording, or document focused on an app, device, or service settings menu or its configuration values goes under `Documents/Settings`. Visible login credentials take priority under `Documents/Login Information`. Setup manuals for purchased products go under `Documents/Purchases & Products`, and telecom service procedures go under `Documents/Contracts/Communications`.
- Study materials and self-improvement books go under `Documents/Self-Improvement`, with a field such as `IT Study` when identifiable, even from the cover alone. Math and science study materials, worksheets, and coursework go under `Documents/Self-Improvement/Math & Science` in all three formats.
- Reading content such as a novel PDF, comic, magazine, or ebook goes under `Documents/Entertainment`. A shot of a physical novel’s cover or a book whose subject is unclear from the cover goes under `Objects & Products/Books` for photos or `Objects/Books` for videos.

In both trees, `Sports` covers you or people close to you playing in a non-professional setting. A professional athlete’s own recording of training or drills also goes under `Sports`. Professional matches, sports broadcasts, and sports watched as a spectator go under `Entertainment/Sports`, including practices, exhibitions, and dance competitions, even when a relative or acquaintance takes part. For other amateur sports, `Sports` is the default when the relationship to the players or the viewing purpose is unclear.

Videos, streams, and TV programs watched for enjoyment generally go under `Entertainment`, as do wide shots of live events. A wide shot of a concert, live music performance, or music festival goes under `Entertainment/Music`, as does a music stream you watched.

Photos and videos of stage performances you watched go under `Entertainment/Theater & Dance` when the focus is on acting or dance, including plays, spoken scenes in musicals, and noncompetitive dance performances or recitals. Wide shots of a stage performance by you or someone close to you, such as your own dance recital, also go under `Entertainment/Theater & Dance`. If a person fills a large share of the frame, use `People/Uncategorized`.

Screenshots and recordings focused on gameplay go under `Entertainment/Games`, even with a settings overlay or little movement. If a game’s settings or controls menu is the subject, use `Documents/Settings`. If in-game chat is the subject, use its document topic, or `Documents/Messages & SNS` when no topic matches. In an esports broadcast or other gameplay video, the larger subject determines the path. A full-frame game with a small presenter inset goes under `Entertainment/Games`. A full-screen commentator with a small gameplay inset goes under `People/Narration`. When the two alternate or share the frame evenly, count the sampled frames in which each is larger. The majority decides, and a tied count goes to `People/Narration`. Photos and videos of people playing shogi, Go, cards, board games, or mahjong also go under `Entertainment/Games` unless a person fills a large share of the frame, in which case they go under `People/Uncategorized`.

When a whole laptop, phone, or tablet is the subject, it goes under `Objects & Products/Home Appliances` in photos or `Objects/Home Appliances` in videos. Individual components go under `PC Parts` in the same object tree.

When the equipment is the main subject, game sets, boards, cards, tiles, and game boxes go under `Objects & Products/Entertainment/Cultural Entertainment Goods` in photos. The `Objects & Products/Entertainment/Athletic Entertainment Goods` category covers non-vehicle gear such as balls, rackets, exercise machines, and sportswear. Videos use the same two goods categories under `Objects/Entertainment`. A bicycle on its own goes under `Objects & Products/Vehicles` in photos and `Objects/Vehicles` in videos.

When an animal is the intended subject, even at a distance, a video goes under `Objects/Animals & Pets` and a photo goes under `Objects & Products/Animals & Pets`. A landscape with an incidental animal goes under `Scenery/Uncategorized`. If the person is the main subject of a shot with an animal, use `People/Uncategorized`.

When the subject is a flower, houseplant, or garden plant, photos go under `Objects & Products/Plants` and videos under `Objects/Plants`. A landscape where the plants are part of the scenery goes under `Scenery/Uncategorized`.

When a single building or structure is the intended main subject of a photo or video, such as a façade, tower, or landmark, use `Scenery/Architecture`. A landscape or cityscape with no single structure as its subject goes under `Scenery/Uncategorized`. If people are incidental to the scenery, classify the scene by its subject under `Scenery`.

When a car, motorcycle, bicycle, or similar vehicle is the subject, photos go under `Objects & Products/Vehicles` and videos under `Objects/Vehicles`. Vehicle registrations and inspection certificates go under `Documents/Vehicles & Transport`.

The sports rule takes precedence. In photos and videos, compare the share of the frame occupied by the person and the held document, ticket, or readable lecture slide. When the document occupies an equal or larger share, choose `Documents` by topic. When the person occupies more, choose `People`, using `People/Narration` for a video presenter speaking to the camera. When no more specific subject rule applies, a person who fills a large share of the frame goes under `People` even if the scene also fits `Entertainment` or `Scenery`. If no other category fits a room scene, choose `Objects` (`Objects & Products` for photos) if one object fills at least half the frame, or `Scenery` otherwise.

A video of a person delivering a monologue, talk, or presentation to the camera goes under `People/Narration`, including in close-up. When a readable slide occupies as much of the frame as the presenter or more, a study slide goes under `Documents/Self-Improvement` and a slide with no matching topic goes under `Documents/Uncategorized`. A fixed shot of an empty beach goes to `Scenery/Uncategorized`.

`--prepare` saves the fixed photo and video trees to `categories.json` and `video_categories.json`. Preparation also succeeds if the retired `pdf_categories.json` is invalid. Older destinations keep their saved trees, including those without `Documents/Travel & Leisure` or with only `Games` under `Entertainment`. Older video trees can also have top-level `Games` and `Narration`, a separate `Cooking` category, or a `Documents` branch ending at subjects such as `Contracts`. When processing a video, `--run` creates any missing video configuration. The year and type folders apply to copies made with older settings too.

When EasySort classifies files with a saved photo or video tree, it adds `Vehicles` and `Plants` under the existing objects category, `Architecture` under `Scenery`, and `Music` and `Theater & Dance` under top-level `Entertainment` where those branches exist. It also adds `Math & Science` under an existing `Documents/Self-Improvement` branch. If the fixed tree includes `Documents`, EasySort adds `Settings` and `Entertainment` alongside the seven document categories introduced previously. If a saved tree contains the former `Sports Equipment` category, EasySort classifies equipment using the new goods categories under `Objects & Products/Entertainment` for photos or `Objects/Entertainment` for videos. EasySort preserves the saved tree file and historical result paths. Older flat photo configurations continue to use their saved category lists. If a subject is unclear or no category in the saved tree fits it, use `Other/Uncategorized`. For example, a laptop can be the clear subject even though the eight-category photo tree has no object category.

**PDFs** use the same rules under `year/PDF/Documents`. A router manual, specification, setup guide, or product warranty goes under `Purchases & Products`. A telecom service agreement or instructions for changing the service go under `Contracts/Communications`. Login credentials visible on the pages provided to the model take priority. A distinct second purpose can add a second copy, and a PDF with no matching category goes under `Documents/Uncategorized`.

When loading a destination with a historical PDF subject list in `pdf_categories.json`, EasySort uses the shared Documents tree. For the former `Education & Qualifications` subject, diplomas belong in `Qualifications & Diplomas` and study materials go under `Self-Improvement` by subject. Files from `Other` or a custom subject are classified by content, with `Documents/Uncategorized` for unmatched topics. Files from `Communications & Utilities` are classified by content. Product manuals go under `Purchases & Products`, service contracts under `Contracts/Communications`, and bills under `Money & Stocks/Receipts, Invoices & Statements`. New classifications use the full tree. Saved results and CSVs remain readable. Upgrading the media pipeline from version 22 to 23 and the PDF pipeline from version 13 to 14 reclassifies previously sorted photos, videos, and PDFs once when they are next scanned.

`--folder-language` controls the names of classification and unsorted folders, with English (`en`) as the default. With English names, failed copies go to `year/Photos/Unsorted Files`, `year/Videos/Unsorted Files`, or `year/Unsorted Files` for PDFs. Processing messages and CSV headers are in English.

<a id="section-3"></a>

## 3. Requirements and first-time setup

### PC requirements

The current [official Ollama requirements for Windows](https://docs.ollama.com/windows#system-requirements) include Windows 10 22H2 or later (Home or Pro). NVIDIA users need driver 551.61 or later; AMD users need a supported ROCm/HIP or Vulkan driver. See the [official GPU support page](https://docs.ollama.com/gpu) before buying or changing hardware. The packaged app includes its Python runtime; general users only need a running Ollama installation and a local model with **vision input support**. Python 3.10 or later with Tkinter is required only when running from source.

Ollama does not publish one minimum RAM or VRAM value for every model. The following values are practical guidance for this app, not official Ollama minimums:

| Intended use | System RAM | GPU | Free storage |
|---|---:|---|---|
| Try a smaller vision model | 16 GB or more | Optional; CPU-only processing works but can be very slow. A supported GPU large enough for the selected model is recommended. | Selected model size, plus space for the organized copies |
| Use the default `qwen3.8:27b` | 32 GB or more | 24 GB VRAM recommended | At least 30 GB for the app, Ollama, and the model, plus space for the organized copies |
| Process large collections faster | 64 GB or more | 24 GB VRAM or more | NVMe SSD with ample model and destination space |

The official [`qwen3.8:27b` model page](https://ollama.com/library/qwen3.8:27b) lists it as a vision model with an approximately 18 GB download. That download size is not the same as required VRAM: context and cache data need additional memory. A 16 GB GPU may run it by moving part of the work to system RAM and the CPU, but processing can be much slower. On a 16 GB RAM or integrated-GPU PC, use a smaller vision-capable model.

The [official Windows guide](https://docs.ollama.com/windows#filesystem-requirements) states that the Ollama installation needs at least 4 GB and that model storage can require tens to hundreds of GB. The table's 30 GB figure is only a working estimate for this app and its default model. Separately, reserve destination space roughly equal to the total size of the source collection because the app copies files. An SSD is recommended for hashing, copying, video-frame extraction, and PDF rendering.

### Choose one first-time setup path

Use **A** for the packaged Windows app. General users do not need to install or operate Python, a virtual environment, BAT files, or PowerShell. Use **B** only when developing or running the source code.

<a id="setup-pattern-a"></a>

#### Pattern A: Packaged app for general users

This path uses Windows screens only. It does not require a separate Python installation or PowerShell.

1. Download the Windows release package supplied by the developer, extract the complete folder, and keep all included files together. Do not move only `EasySort.exe` out of that folder.
2. Open the [official Ollama download page for Windows](https://ollama.com/download/windows), choose **Download manually** if that option is shown, download `OllamaSetup.exe`, and run it. The [official Windows guide](https://docs.ollama.com/windows) identifies this as the easiest installation method and states that it normally installs without administrator rights. Ollama starts in the background after installation.
3. In the current Ollama app, open **Settings**, select **Cloud**, and turn off **Enable cloud models and web search**. If the screen says `The OLLAMA_NO_CLOUD environment variable is currently forcing cloud off.`, cloud is already disabled and no change is needed. The current official app source shows this setting in [`Settings.tsx`](https://github.com/ollama/ollama/blob/c053d1e98537f208b24165446369bd376a015999/app/ui/app/src/components/Settings.tsx#L601-L630) and shows that saving it restarts the local server in [`ui.go`](https://github.com/ollama/ollama/blob/c053d1e98537f208b24165446369bd376a015999/app/ui/ui.go#L1613-L1627), so a PC restart is not required when this switch is available.
4. If the **Cloud** setting is missing or has moved, use the stable method documented in the official FAQ:
   1. Open **Settings** on Windows 11 or **Control Panel** on Windows 10.
   2. Search for **environment variables** and open **Edit environment variables for your account**.
   3. Under **User variables**, choose **New**.
   4. Set the variable name to `OLLAMA_NO_CLOUD` and the value to `1`.
   5. Confirm every open dialog with **OK** or **Apply**.
   6. Restart the PC so the background Ollama application reads the new setting.
5. Open Ollama from the Start menu, then select **Chat** in the left sidebar. Click the current model name shown at the bottom of the Chat screen to open the model list; this is the control referred to as **Select a model** in this README. Use **Find model...** at the top of the list and choose a **local model** that supports image input. If it is not installed, use the download button beside it and wait for the download to finish. The official app source shows the current [picker labels](https://github.com/ollama/ollama/blob/c053d1e98537f208b24165446369bd376a015999/app/ui/app/src/components/ModelPicker.tsx#L142-L205) and [download action](https://github.com/ollama/ollama/blob/c053d1e98537f208b24165446369bd376a015999/app/ui/app/src/components/ModelPicker.tsx#L297-L340). Signing in is only needed for cloud models. The organizer's default is `qwen3.8:27b`, but a smaller local vision model is more practical on a lower-spec PC. Enter the exact local model name in the organizer GUI. See the current [official Quickstart](https://docs.ollama.com/quickstart) if the screen differs.
6. Optional check: press **Windows+R**, open `%LOCALAPPDATA%\Ollama\server.log`, and search for `Ollama cloud disabled: true`. The [official cloud-disable FAQ](https://docs.ollama.com/faq#how-do-i-disable-ollama-cloud-features) states that local-only mode disables cloud models and web search while local models remain available.
7. In File Explorer, open the extracted app folder and double-click **`EasySort.exe`**. The application opens directly without a console window.

Ollama's screen names and buttons can change between releases. The current app has the Cloud switch above, but the official documentation does not yet describe that screen. If the screen differs, use the documented environment-variable fallback and follow the latest [Ollama Quickstart](https://docs.ollama.com/quickstart), [Windows guide](https://docs.ollama.com/windows), [cloud-disable FAQ](https://docs.ollama.com/faq#how-do-i-disable-ollama-cloud-features), and [Windows environment-variable FAQ](https://docs.ollama.com/faq#setting-environment-variables-on-windows). The documentation takes precedence over button names in this README.

<a id="setup-pattern-b"></a>

#### Pattern B: Developer setup from source with PowerShell

1. Install Python 3.10 or later with the Python Launcher and Tcl/Tk components, then install `OllamaSetup.exe` from the [official Windows download page](https://ollama.com/download/windows).
2. Save the cloud-disable setting for the current Windows user:

   ```powershell
   [Environment]::SetEnvironmentVariable("OLLAMA_NO_CLOUD", "1", "User")
   ```

3. Restart Windows so the background Ollama process reads the setting.
4. Open PowerShell in this project folder, download the default vision model, and prepare the app environment:

   ```powershell
   ollama list
   ollama pull qwen3.8:27b
   .\setup_windows.bat
   .\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --help
   ```

If the default tag is unavailable or unsuitable for the PC, choose another existing vision-capable model and pass its exact name with `--model`. The script connects to the local Ollama API at `http://127.0.0.1:11434` and verifies the model's `vision` capability before processing files. It exits before a full run if the model is missing, text-only, or Ollama is stopped.

Setting `$env:OLLAMA_NO_CLOUD="1"` affects only that PowerShell process and does not reconfigure an Ollama application that is already running. The persistent user variable followed by a restart avoids this problem. You do not normally need to run `ollama serve`; the Windows app already runs the server in the background.

### Source/developer only: what the BAT files install

This section does not apply to the packaged Windows app. `start_gui.bat`, `setup_windows.bat`, `.venv`, and the source `.py` files are development and source-run tools and are not required in the general-user release folder.

The GUI, the organizer's PowerShell commands, and developer tests all use the app-specific **`.venv`** inside this project folder. Do not install the app's Python packages into the machine-wide Python environment.

- Double-click **`start_gui.bat`** to run the setup and then open the GUI.
- Double-click **`setup_windows.bat`** to prepare or repair the environment without opening the GUI.

You can safely run either file again. A valid existing environment is reused, and packages are reinstalled only when `requirements.txt` changes or repair is needed. The setup:

1. Finds Python 3.10 or later with Tkinter, trying the Windows Python Launcher first and `python.exe` second.
2. Creates or reuses this project's `.venv` without changing packages used by other applications.
3. Installs the packages in `requirements.txt`, including `ollama`, `Pillow`, `pillow-heif`, `opencv-python`, and `pypdfium2`, plus their dependencies.
4. Checks package compatibility and verifies that the GUI and organizer can import their required modules.
5. Starts the GUI with `.venv` when launched through `start_gui.bat`.

The first setup needs an internet connection, several minutes, several hundred MB of free space, and write permission for this project folder. Leave its console window open until it finishes. `pypdfium2` and PDFium render PDF pages locally; Poppler and Ghostscript are not required.

The BAT files do not install Python, Tkinter, the Ollama application, a model, or `OLLAMA_NO_CLOUD`; complete path A or B first. The official sources above were checked on 2026-11-07.

<a id="section-4"></a>

## 4. Usage

<a id="usage-pattern-a"></a>

### Pattern A: Packaged GUI app (recommended for general users)

After completing setup path A, double-click **`EasySort.exe`** in File Explorer. Keep every file from the release package together in its extracted folder. The app includes its runtime and opens without a console window; you do not need to install Python, manage `.venv`, run a BAT file, or enter a PowerShell command.

The GUI starts with English text and English folder names. It also supports Japanese and Simplified Chinese UI text, plus Japanese and Simplified Chinese folder names. Changing the UI language does not change destination folder names; choose English, Japanese, or Simplified Chinese separately under “Folder-name language.”

1. “English” is selected by default under “表示言語 / UI language / 界面语言.” Select another language there only if you want to change the GUI text.
2. Next to “Source (contains photos, videos, and PDFs),” click `Browse...` and select the folder containing the files to organize.
3. Next to “Destination (where organized copies are saved),” choose where the classified copies will be stored.
4. Under “Ollama model name,” enter the exact name of a vision-capable local model that is already downloaded in Ollama. If you prepared `qwen3.8:27b`, leave the default unchanged. To use a different model, enter its complete name exactly as shown in Ollama, including any tag after `:`. Select the folder-name language. English is the default.
5. The first time you use a new destination, click `① Prepare categories (first time only)` to create its category configurations.
6. When it finishes, use `Open destination` and optionally review `categories.json` and `video_categories.json`.
7. Click `② Start sorting`. Progress and errors appear in the log at the bottom of the window.

The on-screen log is available for troubleshooting even though no console window is shown. Use `Save log...` to create a copy for support, or `Open log folder` to open `%LOCALAPPDATA%\EasySort\logs`. Clearing the on-screen display does not delete the saved session log. Logs can contain local file and folder paths, model names, and error details; review them before sharing them with another person.

#### Add new files to the same destination

Add new photos, videos, or PDFs to the source folder, or select a new source folder. Keep the previous destination, folder language, and model, then click only `② Start sorting`. Do not place source files directly in the destination. Category preparation does not need to be repeated.

If you click `Stop processing`, wait until the GUI reports that the process has stopped. Source files are not deleted. Start again with the same source, destination, folder-name language, and model to verify completed output and resume from the SQLite state. The UI language does not affect processing results.

The GUI starts its bundled processing component with a safe argument list, so sorting, duplicate detection, failed-file handling, and resume behavior are the same as in the source workflow. Detailed messages emitted by the organizer in the processing log and the `results.csv` column headers are in English.

<a id="usage-pattern-b"></a>

### Pattern B: Source and PowerShell (developers)

Run `setup_windows.bat` to prepare or check the app-specific `.venv` in any of these cases:

- Before using this app from PowerShell for the first time
- After downloading a newer version from GitHub and replacing the files in this app folder, including an update made with `git pull`
- When an error mentions `.venv` or a Python package

Running it again checks the packages required by the newer version and updates `.venv` only when needed. An existing valid environment is reused. If `sort_photos_ai_v2.py` is stored in `C:\AI`:

```powershell
cd C:\AI
.\setup_windows.bat
```

#### Step 1: Generate category configurations (`--prepare`)

Use `--folder-language en` to create English destination folders:

```powershell
.\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --source "D:\" --dest "E:\Organized Files" --model "qwen3.8:27b" --folder-language en --prepare
```

Preparation writes the photo tree to `categories.json` and the video tree to `video_categories.json` in a new destination. Files are copied during `--run`.

Existing `categories.json` and `video_categories.json` files are validated and are **not overwritten automatically**. Back up and remove a configuration only when you intentionally want to regenerate it.

#### Step 2: Review the category configurations

Open `categories.json` and `video_categories.json` to review the trees for the selected folder language. Both configurations accept previously shipped trees. The photo configuration also supports older `base_categories` and `subcategories` lists.

#### Step 3: Classify and copy all files (`--run`)

Use the same folder language that created the configurations:

```powershell
.\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --source "D:\" --dest "E:\Organized Files" --model "qwen3.8:27b" --folder-language en --run
```

Images, videos, and PDFs are copied using these layouts:

```text
destination\year\Photos\category path\original_name_path_identifier_SHA256.extension
destination\year\Videos\category path\original_name_path_identifier_SHA256.extension
destination\year\PDF\Documents\category path\original_name_path_identifier_SHA256.pdf
destination\year\Photos\Unsorted Files\original_name_path_identifier_SHA256.extension
destination\year\Videos\Unsorted Files\original_name_path_identifier_SHA256.extension
destination\year\Unsorted Files\original_name_path_identifier_SHA256.pdf
```

The path-derived identifier and content SHA-256 prevent collisions between same-named files from different folders and prevent changed content from overwriting an earlier copy.

If analysis, classification, or publication fails, the script copies a stable, readable source into `Unsorted Files` with `--folder-language en`, `振り分け不能フォルダ` with `--folder-language ja`, or `无法分类的文件` with `--folder-language zh-CN`. The source stays in place. The row remains `error`, the `Destination` column in `results.csv` points to the failure copy, and the run still exits nonzero. A later run retries the file; after a successful sort, the script removes the old failure copy only after verifying its ownership and contents. A failure copy cannot be made when the source disappears, changes while being read, is unsafe or unreadable, or when the destination is unwritable or full. That secondary error is recorded with the original sorting error in `results.csv`.

The current version ends with the English summary `Processing results: copied N / duplicates N / skipped N / old copies removed N / failed copies N / failed N`, followed by `Results: <path>`. If the `failed copies N` field is absent, the app files predate the failure-copy feature. Update the complete packaged app folder, then rerun with the same source, destination, folder language, and model. Previous `error` rows are retried, and stable, readable failed sources are copied into the localized unsorted folder above. Developers running from source can use `start_gui.bat` or `setup_windows.bat` to verify and update the app-local environment when needed.

Managed `失敗` or `Failed` copies created by an older version are not moved in bulk or deleted unconditionally. The app retries the source and cleans up an old copy only after safely verifying its ownership and contents.

The script calculates SHA-256 over every file's complete contents. When multiple photos or videos of the same processing type are byte-for-byte identical, or multiple PDFs are identical, the first source that can be processed successfully in sorted path order becomes the canonical item. It is classified once and copied to each selected category. The remaining sources reference those same copies. Identical files remain duplicates even when their timestamps or extensions differ. The canonical item's year is used. Duplicate files in the source folders are never deleted.

Only exact byte equality counts as a duplicate. Images that were resized, recompressed, edited, or had metadata changed are treated as different files even when they look the same.

For PDFs, the script renders up to four representative pages locally as JPEG images: the first two pages, a middle page, and the final page where available. It sends those individual images to Ollama. It does not send the original PDF as a whole to an external service. Password-protected, empty, and damaged PDFs cannot be classified; when the source can be read safely, the original file is copied to the localized unsorted folder and its error is recorded in `results.csv`.

#### Use a different destination drive

```powershell
.\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --source "D:\" --dest "F:\Organized Files" --folder-language en --prepare
.\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --source "D:\" --dest "F:\Organized Files" --folder-language en --run
```

<a id="section-5"></a>

## 5. Command-line options

| Option | Required | Description |
|---|---|---|
| `--source PATH` | Yes | Drive or folder to search recursively for photos, videos, and PDFs |
| `--dest PATH` | Yes | Destination for organized copies |
| `--model NAME` | No | Ollama model name; default: `qwen3.8:27b` |
| `--folder-language {en,ja,zh-CN}` | No | Language for category, subcategory, and unsorted folder names (default `en`) |
| `--prepare` | Choose one | Prepare the photo and video category configurations |
| `--run` | Choose one | Classify and copy all supported files using the configurations |

`--prepare` and `--run` are mutually exclusive.

`categories.json` and `video_categories.json` store the `folder_language` used to create them. Always use the same language for `--prepare` and `--run` in one destination. A mismatch is rejected before processing to prevent mixed folder trees. Use a different `--dest` when switching among English, Japanese, and Simplified Chinese. Do not switch languages by editing only `folder_language` in an existing configuration. For backward compatibility, configuration files created by an older version without this field are treated as Japanese (`ja`); this legacy rule does not change the English default for new configurations.

To list all options:

```powershell
.\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --help
```

<a id="section-6"></a>

## 6. Supported formats

**Images:** `.jpg`, `.jpeg`, `.png`, `.webp`, `.heic`, `.heif`, `.bmp`, `.tif`, `.tiff`

**Videos:** `.mp4`, `.mov`, `.m4v`, `.avi`, `.mkv`, `.webm`, `.wmv`, `.mts`, `.3gp`

**Documents:** `.pdf`

For videos, OpenCV samples frames at approximately 10%, 40%, 70%, and 90% and combines them into one image. If the frame count is unavailable, EasySort seeks to those points by timestamp. If it cannot determine the duration or retrieve any frames by seeking, it reads up to four frames from the start. **The model does not play or fully understand the video, and audio is not analyzed.** A video is reported as an error when OpenCV cannot decode its codec.

A supported extension does not guarantee successful processing when a file is damaged or uses an unsupported codec.

<a id="section-7"></a>

## 7. How the year is selected

- **Images:** Prefer EXIF DateTimeOriginal, DateTimeDigitized, or DateTime
- **Images without a usable EXIF date:** Use the file modification time
- **Videos:** Use the file modification time
- **PDFs:** Use the file modification time

Copying or downloading a file can change its modification time, so the selected year may differ from the actual capture or document year. Video creation-time metadata is not parsed.

<a id="section-8"></a>

## 8. Resume and rerun behavior

Processing state is stored in `progress.sqlite3` under the destination.

### Add new files to the same destination

Add new files to the source or specify another source to sort more files into the same destination. Do not place source files directly in the destination. Use the existing category configuration, the same `--folder-language`, and the same model; there is no need to run `--prepare` again while the required configuration files already exist.

On each later `--run`:

- Every source file is scanned and hashed again. An unchanged file with a valid destination copy is verified and marked as skipped without another AI classification.
- A new file with new content is classified and copied normally.
- A new source whose bytes exactly match a previously processed file of the same processing type reuses the verified existing destination copy and is recorded as `duplicate`; another copy is not created.
- A previously failed source included in the scan is retried. After it succeeds, only a verified, script-owned failure copy is removed.
- `results.csv` is regenerated from all source records retained in `progress.sqlite3`, rather than containing only the latest batch. You may also use a different source folder with the same destination; its absolute source paths are added to the existing records.

Removing a source file or omitting its old source folder from a later run does not remove its destination copy or database record. If a file at the same source path changes contents, the changed file is processed as a new version and the earlier destination copy is retained for safety. Delete such retained copies manually only after reviewing them.

On a later `--run`, a file is skipped only when all relevant state still matches:

- Source path
- File size
- Modification time
- The selected `folder_language`
- The fingerprint of the photo tree, video tree, or built-in PDF Documents tree for the chosen language
- Model name, model digest, and classification pipeline version
- Destination is a regular file inside the configured output tree with the expected size
- Stored SHA-256 matches the destination contents

Changed files and files with missing or invalid destination copies are classified and copied again. Updating the model, changing the taxonomy, or changing the classification logic causes affected files to be classified again once. If a taxonomy edit changes a destination path, the script removes the old managed copy only after verifying ownership and contents. A copy it cannot verify is retained and reported as a failure.

For identical source content, the script verifies that the existing destination is managed by this script, is a regular single-link file inside the destination, and still has the expected contents. Before removing a redundant managed copy, it records the deletion in SQLite, atomically moves the old copy into `.sort_photos_ai_trash`, and re-verifies the canonical copy. If interrupted, the next run resumes from the quarantine state and restores the old copy when the canonical copy cannot be verified. On POSIX systems, a zero-byte managed tombstone may remain in this folder after content is safely released, preventing a concurrent same-name replacement from being deleted.

Before publishing a new destination copy, the script records the intended publication in SQLite. If it stops after copying but before committing the processed row, the next run adopts only a copy whose file name, size, and SHA-256 match the recorded intent.

For strict duplicate and destination verification, every `--run` recalculates SHA-256 from the complete contents of every source file and verifies destination contents. Reruns can therefore take time when the collection contains large videos.

If a source file's size, modification time, or file identity changes during hashing, AI analysis, or copying, that copy is not committed and the file is recorded as an error for retry on the next run. Stable failed files are retained in the localized unsorted folder as described above. When stopped with `Ctrl+C`, the script exports completed rows to `results.csv` before exiting. Run the same command again to resume; error rows are also retried.

If another process is already using the same destination, a second process exits without starting.

### If a drive letter or folder location changes

The processing history records the absolute paths of source files and destination copies. If the drive letter or folder location of the source or destination changes (for example after remounting a drive), a recorded destination copy can no longer be verified as being inside the destination. Affected files, including ones already processed, are then classified and copied again, which can add extra copies to the destination. Source files are never modified or deleted.

To resume where you left off, restore the original drive letter and folder locations, then rerun exactly the same command as before the interruption. If you run with the changed locations, `--dest` must still point at the same folder as before (the folder containing `progress.sqlite3`). Pointing it at a different folder, such as a drive root, cannot read the history and does not resume.

On Windows, restore a drive letter in Disk Management: right-click the drive, choose "Change Drive Letter and Paths", then "Change", and pick the letter. If two drives have swapped letters, they cannot be swapped directly: first change one of them to a free letter (for example X:), then change the other to its original letter, and finally change the first one to the remaining letter. Close every program using those drives before changing their letters.

<a id="section-9"></a>

## 9. Management files

The destination contains these management files:

| File | Purpose |
|---|---|
| `categories.json` | Folder language and photo category tree, including saved taxonomies from older destinations |
| `video_categories.json` | Folder language and fixed video category tree |
| `progress.sqlite3` | Processing history used for safe resume |
| `results.csv` | Source, destination, year, result status, error, and duplicate source records |
| `.sort_photos_ai.lock` | Prevents simultaneous processes for one destination; the file remains after exit |
| `.sort_photos_ai_trash` | Safely quarantines and removes or restores redundant managed copies; zero-byte tombstones may remain |

`categories.json`, `video_categories.json`, and `results.csv` are written completely to temporary files before replacement, reducing the chance of a partially written file after interruption.

The English header row is `Source File`, `Main Category`, `Subcategory`, `Year`, `Year Source`, `Destination`, `Status`, `Error`, `Duplicate Of`, and `Category Path`. `Category Path` contains the category levels beneath the type folder, joined with `/`. For a video in `Videos/Objects/Food`, the path is `Objects/Food` and `Destination` gives the full file path.

`results.csv` uses UTF-8 with a BOM for convenient opening in Excel. Each source has one row per selected destination, so a source copied to two categories appears twice. The CSV is exported every 50 files, on interruption, and at completion. Duplicate rows have status `duplicate` and identify the canonical source in `Duplicate Of`. Error rows remain `error`; when a failure copy was created, `Destination` points to it. Values beginning with `=`, `+`, `-`, `@`, a tab, or a carriage return are prefixed so Excel treats them as text rather than formulas.

<a id="section-10"></a>

## 10. Safety and limitations

1. **Start with a small test set.** AI classification is not perfect. Do not plan to delete source files based only on its output.
2. **Protect personal information.** Images of documents or login details and representative pages rendered from PDFs are sent to your local Ollama server for analysis. Prompts tell the model not to return personal information, but **the destination contains complete copies of the original files**. Review disk encryption, permissions, and backup destinations.
3. **Check destination capacity.** A file assigned to two categories uses space for two full copies. Exact duplicates share those destination copies. Failure copies also consume space, and a collection with many large videos can require more space than 10,000 photos.
4. **Source and destination may share a drive.** `--source "D:\" --dest "D:\Organized Files"` is supported, and the destination tree is excluded from scanning. The destination cannot equal the source or be an ancestor of the source.
5. **Photo and video categories are fixed.** EasySort uses the separate trees saved in `categories.json` and `video_categories.json` for each destination.
6. **Large models can be slow.** New unique content requires AI inference. Duplicates avoid repeated inference but still require SHA-256. A 27B model on a 16 GB GPU may offload to CPU and RAM and take considerable time.
7. **Ollama endpoint is fixed.** The script connects to `127.0.0.1:11434`. Check that Ollama is running if it does not respond.
8. **Failures produce a nonzero exit code.** If any file or safe redundant-copy deletion fails during `--run`, the script saves SQLite and CSV results, then exits nonzero even when the failed source was copied to `Unsorted Files`, `振り分け不能フォルダ`, or `无法分类的文件`. Review the final English `copied`, `duplicates`, `skipped`, `old copies removed`, `failed copies`, and `failed` counts.
9. **Keep one language per destination.** Use a separate destination when switching `--folder-language`; existing configurations reject a language mismatch.

<a id="section-11"></a>

## 11. Troubleshooting

**View or share a troubleshooting log**

Processing details remain available inside the GUI even though the packaged app does not open a console. Use `Save log...` to save a copy, or `Open log folder` to open `%LOCALAPPDATA%\EasySort\logs`. Each session has a local log. Clearing the text shown in the GUI does not delete that file.

Logs can include source and destination paths, file names, the selected model, and error details. Review a log and remove information you do not want to disclose before attaching it to a public GitHub Issue or sending it to support. The app does not upload these logs automatically.

**`EasySort.exe` does not open**

Keep the complete extracted release folder together; do not copy only `EasySort.exe` elsewhere. Try extracting a fresh copy to a local folder, then start it again. Check Windows Security or other security software if it quarantined a packaged component. If the app opened previously, inspect `%LOCALAPPDATA%\EasySort\logs` for the latest session log.

**Source version only: the GUI does not open after double-clicking `start_gui.bat`**

**Pattern A: Check with Windows screens**

Keep `start_gui.bat`, `setup_windows.bat`, `setup_app.py`, `requirements.txt`, `sort_photos_ai_gui.py`, and `sort_photos_ai_v2.py` in the same folder. First double-click `setup_windows.bat` to keep the setup error visible.

If setup fails, check the internet connection, free space, proxy or security software, and write permission for the project folder.

**Pattern B: Check with PowerShell**

Run the setup directly to keep its error visible:

```powershell
.\setup_windows.bat
```

If the Python Launcher is missing, install Python 3.10 or later with the Python Launcher and Tcl/Tk components. If Ollama or a model is unavailable, the error appears in the log at the bottom of the GUI.

**Source version only: recreate the app-specific Python environment**

Close the GUI and every setup window. Delete **only the `.venv` folder inside this project folder**, then double-click `start_gui.bat` again. Do not delete `progress.sqlite3`, `categories.json`, `video_categories.json`, or any photos in the destination.

The `.venv` folder is generated automatically and does not need to be backed up or copied to another PC. If the project folder was moved and the environment no longer works, delete only `.venv` at the new location and let setup recreate it.

If setup says that ownership of an existing `.venv` cannot be confirmed, rename or move that folder first. Delete it only when you know it was generated for this app and contains nothing you need.

**A run was stopped from the GUI or the window was closed during processing**

Wait for the stop to complete, then use the same source, destination, and folder language and start sorting again. The program verifies completed records and resumes the remaining work.

**`ollama serve` reports `bind: Only one usage of each socket address...`**

The Windows Ollama application is already running in the background and using `127.0.0.1:11434`; a second server cannot use the same address.

**Pattern A: Resolve with Windows screens**

Close the PowerShell window that shows the error, restart the PC, and use the background application without running `ollama serve`.

**Pattern B: Check with PowerShell**

Check the existing process:

```powershell
ollama list
```

To reapply `OLLAMA_NO_CLOUD`, save the user environment variable as described under Requirements and restart the PC. If a technical workflow specifically needs a manual `ollama serve` process, fully stop the background Ollama application first.

**Source version only: `ModuleNotFoundError` appears**

Close the GUI, rerun the dedicated-environment setup, and confirm that the app starts with its `.venv` Python:

```powershell
.\setup_windows.bat
.\.venv\Scripts\python.exe .\sort_photos_ai_v2.py --help
```

Do not install the missing package into the machine-wide Python environment. If the error continues, recreate `.venv` as described above.

**The model is missing or does not support images**

**Pattern A: Check with Ollama's screens**

Open Ollama, select **Chat** in the left sidebar, and click the current model name at the bottom to open the model list. Use **Find model...** and confirm that the local vision model entered in the organizer GUI has finished downloading.

**Pattern B: Check with PowerShell**

```powershell
ollama list
```

Confirm that the exact tag exists locally and that the model accepts image input. The script checks this before a full run and exits when Ollama is stopped, the model is missing, or the model is text-only.

**`categories.json` is missing**

Run `--prepare` before processing photos. Video-only runs can create the missing video configuration. PDF-only runs use the built-in Documents tree and create `categories.json` if needed to record the folder language.

**A configuration says it is for another `--folder-language`**

The requested language differs from the one saved in the destination configuration. Run with the stored language, or choose a different destination and run `--prepare` with the language you want. Do not switch an existing destination by editing only the configuration's `folder_language` value.

**A PDF cannot be read or reports a password error**

The script does not remove PDF passwords. Put an unprotected working copy in the source folder or exclude that PDF. Password-protected, damaged, and page-less PDFs remain errors; if the original can be read safely, it is copied unchanged to the localized unsorted folder and the details remain in `results.csv`.

**A video cannot be read**

OpenCV may not support that video's codec. Check the corresponding error in `results.csv`; if the original can be read safely, it is also copied unchanged to the localized unsorted folder.

**The same photo remains in multiple destination folders**

Check the status in `results.csv`. A source assigned to two categories has two destination rows. Exact source duplicates have status `duplicate` and share the copy in each selected category. Visually identical images are not merged when recompression, editing, resizing, or metadata changes make their bytes differ. A previous managed copy is retained when the script cannot safely verify its ownership, links, or contents, and the cleanup is reported as a failure.

---

### Recommended first test

Before using an entire drive, copy a total of 10 to 20 representative images, videos, and PDFs into a test source. Run `--prepare`, review `categories.json` and `video_categories.json`, then run `--run` with the same `--folder-language` and a test destination.

### Developer tests

The file-safety and resume tests do not require Ollama to be running:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

<a id="section-12"></a>

## 12. License

EasySort is free software licensed under **GNU GPL version 3 or any later version (`GPL-3.0-or-later`)**. You may use, study, modify, copy, and redistribute it under the GPL. The official signed Microsoft Store build may be sold for convenient installation, updates, and support; purchasing it does not remove the recipient's GPL rights, including redistribution rights.

See [LICENSE](LICENSE) for the complete, legally authoritative English GNU GPLv3 text and [LICENSE.md](LICENSE.md) for the program notice and informational Japanese and Simplified Chinese summaries. Bundled third-party components remain subject to their own terms; the Windows build collects the license texts and notices available from its packaged dependencies under `Third-Party Licenses`.

Microsoft Store preparation is tracked in [STORE_EULA.md](STORE_EULA.md), [PRIVACY.md](PRIVACY.md), [the localized Store listing draft](docs/STORE_LISTING_DRAFT.md), and [STORE_RELEASE_CHECKLIST.md](STORE_RELEASE_CHECKLIST.md). These drafts do not mean that the current development build is ready for public Store submission.
