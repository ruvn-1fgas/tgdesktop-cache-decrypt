# Telegram Desktop Cache Decryptor

[![Python Version](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![Tested Version](https://img.shields.io/badge/Telegram%20Desktop-v6.3.9%20x64-blue.svg)](https://desktop.telegram.org/)

Python tool to decrypt and extract cached media files from Telegram Desktop.\
Recover photos, videos, GIFs, and other media files stored in Telegram's encrypted cache.

## How It Works

Telegram Desktop stores cached media in an encrypted format.\
This tool:

1. **Extracts the Local Encryption Key** from Telegram's `key_datas` file
2. **Decrypts the Master Key** using PBKDF2 and AES-IGE encryption
3. **Processes Cache Files** in the `user_data` directory
4. **Decrypts Each File** using AES-CTR mode with derived keys
5. **Identifies File Types** by analyzing file signatures
6. **Organizes Output** into structured directories

The decryption process uses the same cryptographic algorithms that Telegram Desktop uses internally, ensuring perfect compatibility.

## Prerequisites

- **Python 3.12 or higher**
- **Telegram Desktop** installed with cached data

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/ruvn-1fgas/tgdesktop-cache-decrypt.git
cd tgdesktop-cache-decrypt
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage

Simply run the script:

```bash
python main.py
```

### Custom Telegram Path

If Telegram is installed in a non-standard location, create a `.env` file:

```env
TELEGRAM_PATH=C:/Custom/Path/To/Telegram Desktop/tdata
```

Or modify `settings.py` directly.

## Output Structure

The tool creates two output directories:

### 1. `decrypted/`

Contains the full decrypted cache structure, preserving Telegram's original directory hierarchy:

```
decrypted/
├── user_data/
│   ├── media_cache/
│   │   ├── 0/
│   │   │   ├── 00/
│   │   │   │   ├── XXXXXXXXXXXX.png
│   │   │   │   ├── XXXXXXXXXXXX.jpg
│   │   │   │   └── ...
│   │   │   ├── 0A/
│   │   │   │   └── ...
│   └── ...
```

### 2. `decrypted_combined/`

Contains all media files (matching [`COMBINE_EXTENSIONS`](settings.py#L39)) in a single flat directory for easy browsing:

```
decrypted_combined/
├── XXXXXXXXXXXX.jpg
├── XXXXXXXXXXXX.png
├── XXXXXXXXXXXX.mp4
├── XXXXXXXXXXXX.gif
└── ...
```

**Note:** If files have identical names, automatic numbering is applied (e.g., `XXXXXXXXXXXX_1.jpg`, `XXXXXXXXXXXX_2.jpg`).

# Telegram Desktop Cache Decryptor

**Инструмент для восстановления медиафайлов из зашифрованного кеша Telegram**

## Как это работает

Telegram Desktop хранит кешированные медиафайлы в зашифрованном виде\
Этот инструмент:

1. **Извлекает локальный ключ шифрования** из файла `key_datas` Telegram
2. **Расшифровывает мастер-ключ** используя PBKDF2 и шифрование AES-IGE
3. **Обрабатывает файлы кеша** из директории `user_data`
4. **Расшифровывает каждый файл** используя режим AES-CTR с производными ключами
5. **Определяет типы файлов** по сигнатурам файлов
6. **Сохраняет результат** в структурированные директории

Процесс расшифровки использует те же криптографические алгоритмы, что и сам Telegram Desktop, что обеспечивает полную совместимость.

## Требования

- **Python 3.12 или выше**
- **Telegram Desktop** установлен с кешированными данными

## Установка

### 1. Клонируйте репозиторий

```bash
git clone https://github.com/ruvn-1fgas/tgdesktop-cache-decrypt.git
cd tgdesktop-cache-decrypt
```

### 2. Установите зависимости

```bash
pip install -r requirements.txt
```

## Использование

### Базовое

Запуск скрипта:

```bash
python main.py
```

### Нестандартный путь к Telegram

Если Telegram установлен в нестандартном месте, создайте файл `.env`:

```env
TELEGRAM_PATH=C:/Custom/Path/To/Telegram Desktop/tdata
```

Или измените `settings.py` напрямую.

### Переменные окружения

Создайте файл `.env` для пользовательских путей:

```env
TELEGRAM_PATH=C:/ProgramData/Telegram Desktop/tdata
```

## Структура результатов

По-умолчанию создаются 2 выходыне директории:

### 1. `decrypted/`

Содержит полную расшифрованную структуру кеша, сохраняя оригинальную иерархию Telegram:

```
decrypted/
├── user_data/
│   ├── media_cache/
│   │   ├── 0/
│   │   │   ├── 00/
│   │   │   │   ├── XXXXXXXXXXXX.png
│   │   │   │   ├── XXXXXXXXXXXX.jpg
│   │   │   │   └── ...
│   │   │   ├── 0A/
│   │   │   │   └── ...
│   └── ...
```

### 2. `decrypted_combined/`

Содержит все медиафайлы (соответствующие [`COMBINE_EXTENSIONS`](settings.py#L39)) в одной плоской директории для удобного просмотра:

```
decrypted_combined/
├── XXXXXXXXXXXX.jpg
├── XXXXXXXXXXXX.png
├── XXXXXXXXXXXX.mp4
├── XXXXXXXXXXXX.gif
└── ...
```

**Примечание:** Если файлы имеют одинаковые имена, применяется автоматическая нумерация (например, `XXXXXXXXXXXX_1.jpg`, `XXXXXXXXXXXX_2.jpg`).
