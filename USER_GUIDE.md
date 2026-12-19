# EasySort User Guide

**English** | [日本語](USER_GUIDE.ja.md) | [简体中文](USER_GUIDE.zh-CN.md)

EasySort organizes copies of your photos, videos, and PDFs into ordinary Windows folders using a local Ollama model.

## Before you start

1. Keep the complete EasySort release folder together. Do not move only `EasySort.exe` out of it.
2. Install Ollama from the [official Windows download page](https://ollama.com/download/windows).
3. In Ollama, download a **local model that supports image input**. Keep Ollama running in the background while using EasySort.
4. To keep classification local, disable Ollama Cloud and use a local model. See the [official Ollama FAQ](https://docs.ollama.com/faq#how-do-i-disable-ollama-cloud-features) if the setting has moved in a newer version.

## Organize files

1. Double-click `EasySort.exe`.
2. Select the display language.
3. Choose the **Source** folder containing the files to organize.
4. Choose the **Destination** folder for the organized copies.
5. Confirm the local Ollama model name and the language for destination folder names.
6. The first time you use a destination, click **① Prepare categories**. EasySort saves the fixed photo and video categories.
7. Click **② Start sorting**.

Look under the year folder for organized copies. A boarding-pass photo can go to `2025/Photos/Documents/Tickets/Transport`, a video of your soccer practice to `2025/Videos/Sports/Uncategorized`, and a PDF rental contract to `2025/PDF/Documents/Contracts/Housing`.

At a newly prepared destination, photos, videos, and PDFs share the same `Documents` tree. Payslips go under `Salary & Income`, bank statements under `Finance & Insurance`, and product manuals under `Purchases & Products`. An app settings screen goes under `Documents/Settings` unless it shows login credentials, which take priority. A novel PDF goes under `Documents/Entertainment`, and a photo of its printed cover goes under `Objects & Products/Books`.

Older destinations keep their saved photo and video categories. EasySort creates a missing video tree when needed and maps older PDF subject lists to the current Documents tree.

If you later add files, use the same destination, model, and folder-name language, then click only **② Start sorting**. Completed work is checked and reused.

## Troubleshooting logs

Processing messages appear at the bottom of the EasySort window.

If the log reports `conflicting names` such as `Travel` and `travel`, open the saved category list in the destination (`categories.json` for photos or `pdf_categories.json` for older PDF lists). Rename one entry so the pair stays distinct when capitalization is ignored. If one name is required, such as `Uncategorized` in an English photo subcategory list or `Other` in an English PDF list, rename the other entry. Save the file and retry the step that reported the error.

- **Save log...** saves a copy that you can send to support.
- **Open log folder** opens `%LOCALAPPDATA%\EasySort\logs`.
- **Clear display** clears only the text on screen. It does not delete the saved session log.
- **Privacy** opens the privacy notice stored with the app.
- **Licenses & source** opens the local index for the GPL license, exact
  application source, third-party notices, licenses, and corresponding-source
  materials stored with the app.

Logs can contain local folder paths, file names, the selected model, and error details. Review a log before sharing it. EasySort does not upload logs automatically.

## Safety

- Source files are left in place; EasySort creates organized copies.
- Byte-for-byte duplicates of the same type (photos, videos, or PDFs) share one copy per selected category.
- When sorting fails and the source can still be copied safely, look for its unsorted folder under that year’s `Photos` or `Videos` folder. The unsorted folder for PDFs is directly under the year.
- AI classification can be wrong. Review the results, especially identity documents, login information, contracts, and other sensitive files.
- Keep the source files until you have reviewed the results, and make sure the destination has enough free space for the copies.
