<div align="center">

<img src="assets/banner.svg" alt="A kraft paper gift box with a red ribbon and a photo of a power plant coming out of it, a tag marked orders.txt and a skyline with the lights going out" width="100%"/>

# TryHackMe: Unwrap the Evidence (Advent of Cyber 2026, Day 17): Write-up

**Repairing a wiped JPEG signature, reading the EXIF time and place, and opening an encrypted zip hidden behind the picture**

![room](https://img.shields.io/badge/room-Unwrap%20the%20Evidence-6dff9a?style=for-the-badge&labelColor=06110d)
![event](https://img.shields.io/badge/Advent%20of%20Cyber%202026-Day%2017-ffb703?style=for-the-badge&labelColor=06110d)
![category](https://img.shields.io/badge/category-Digital%20Forensics%20%7C%20Stego-ff4d5e?style=flat-square&labelColor=06110d)
![tools](https://img.shields.io/badge/tools-xxd%20%7C%20hex%20editor%20%7C%20exiftool%20%7C%20strings%20%7C%20binwalk%20%7C%20unzip-4fd8ff?style=flat-square&labelColor=06110d)

</div>

**Category:** Advent of Cyber 2026, Day 17
**Duration:** 60 min
**Objective:** Repair a corrupted evidence file left behind by the GET Bandits, extract its metadata, and recover a file hidden inside it.

> [!IMPORTANT]
> **The whole case in one line:** `grid_dump` is a JPEG whose first three bytes were set to zero, so `file` called it `data`; putting `FF D8 FF` back opens a picture of a power plant marked `OPERATION-BLACKOUT`, its EXIF block says `2026:12:15 03:47:22` and London, and 272 bytes of encrypted zip plus a password note are tucked behind the picture, which unlock `orders.txt` with the C2 address `10.10.13.37`.

> [!NOTE]
> **About the images.** The 10 screenshots in `images/` are included as provided, in the order of the write-up, and each has a short "Figure N" note below it. The banner and Figures 2, 7, 10, 14 and 15 are drawings made by `assets/make_assets.py`. The bytes in them are the ones visible in the hex dumps of the screenshots, and the offsets, lengths, sizes, clock hands, weekday and coordinates are computed by the script and checked against the text and the screenshots.

## Scenario

The GET Bandits blacked out Wareville and left behind a single damaged file, `grid_dump`, on a machine at the power grid. The file would not open. The task is digital forensics: identify the file's true type from its raw bytes, repair its corrupted signature, extract its hidden EXIF metadata to determine when and where the bandits operated, and recover a file concealed inside the image using steganography-style data hiding.

---

## Task 2: Bringing the Evidence Back to Life

### Step 1: Identify the file

```bash
cd Desktop
ls
file grid_dump
```

```
grid_dump: data
```

The `file` command reports `data`, meaning it cannot recognize any known file signature, a strong indicator the file's header (magic bytes) has been tampered with.

**Question: What does the system report the file type as?**
**Answer: `data`**

### Step 2: Inspect the raw bytes

```bash
xxd grid_dump | head -2
```

![file and xxd showing the corrupted header](images/01_file_and_xxd_initial.png)

> **Figure 1.** On the `ubuntu@tryhackme` machine, `ls` in the `Desktop` folder lists `grid_dump` and `mate-terminal.desktop`, `file grid_dump` answers `data`, and `xxd | head -2` prints the first 32 bytes. The line starts with `0000 00e0` and its text column reads `......JFIF......`; the second line reads `.......6Exif..MM`.

```
00000000: 0000 00e0 0010 4a46 4946 0001 0100 0000  ......JFIF......
00000010: 0000 0000 ffe1 0136 4578 6966 0000 4d4d  .......6Exif..MM
```

The entire magic byte signature at the start was wiped to zeros. However, the readable text on the right clearly shows **JFIF**, and shortly after, **Exif**, both strong markers of a JPEG image with embedded EXIF metadata.

Cross-referencing the magic byte table:

| File Type | Magic Bytes (Hex) | Readable Marker |
|---|---|---|
| JPEG image | `FF D8 FF` | JFIF / Exif |

<div align="center">
<img src="assets/magic-bytes.svg" alt="The first 40 bytes of the file before and after the repair with the three wiped signature bytes highlighted, and how the file command reads the bytes" width="100%"/>
</div>

> **Figure 2.** The first 40 bytes before and after the repair, coloured by role. Only the first three cells differ: `00 00 00` against `FF D8 FF`. The `E0` after them is the second half of the next marker and was never damaged. Below, each phrase of the `file` output of Figure 6 is read back from the bytes: `JFIF standard 1.01` from `01 01`, `aspect ratio` from the units byte, `density 0x0` from four zero bytes, `segment length 16` from `00 10`, and `TIFF image data, big-endian` with `direntries=6` from `4D 4D 00 2A` and `00 06`. The script computes each of them.

**Question: What type of file is the evidence?**
**Answer: `JPEG image`**

### Step 3: Repair the signature with a hex editor

The standard JFIF header is `FF D8 FF E0 00 10 4A 46 49 46 00` (`FFD8FF` followed by `E0 00 10` and the string `JFIF\0`). In this file, everything from `E0 00 10 4A 46 49 46 00` onward was intact; only the first three bytes (`00 00 00`) needed to be restored to `FF D8 FF`.

A GUI hex editor (GHex) was used instead of the terminal-based `hexedit`:

```bash
which ghex
ghex grid_dump
```

Before the fix, offset `0x00000000` showed `00 00 00 E0 00 10 4A 46 49 46 00 01 ...`:

![GHex at offset 0 before the fix](images/02_ghex_before_fix.png)

> **Figure 3.** A wide hex view with 40 bytes per row (offsets `00000000`, `00000028`, `00000050` and so on) and an ASCII column on the right, where `JFIF`, `6Exif`, `MM` and the date `2026:12:15 03:47:22` can be read. The first row starts `00 00 00 E0 00 10 4A 46 49 46 00 01`. The status line at the bottom, `--- grid_dump --0x0/0x92B42--0%`, is the style of the terminal editor `hexedit`, although the text above says GHex was used; I kept the original wording. `0x92B42` is the file size: 600,898 bytes, which the viewer of Figure 8 shows as 600.9 kB.

The first three bytes were overwritten to `FF D8 FF`, and the file was saved (File → Save):

![GHex after the fix — header now reads FF D8 FF E0 00 10 4A 46 49 46 00](images/03_ghex_after_fix.png)

> **Figure 4.** The same view after the edit: the first row now starts `FF D8 FF E0 00 10 4A 46 49 46 00 01`, and nothing else on the screen has changed. The picture is cut off at offset `0x230`, so the status line is not visible.

**Question: What is the full magic byte signature (in hex) you restored?**
**Answer: `FF D8 FF`**

### Step 4: Confirm the repair

Once saved, the file manager immediately recognized the file and rendered a thumbnail:

![grid_dump now shows an image thumbnail](images/04_file_icon_recognized.png)

> **Figure 5.** The icon of `grid_dump` on the desktop is now a small picture of a power plant instead of a generic file icon. The file manager chooses the icon from the file's type, so it recognises the JPEG signature.

```bash
file grid_dump
```

![file command confirms JPEG image data with Exif/GPS metadata](images/05_file_command_confirms_jpeg.png)

> **Figure 6.** The same command as in Figure 1 now prints a long description, wrapped by the terminal: `JPEG image data, JFIF standard 1.01, aspect ratio, density 0x0, segment length 16`, then the Exif part (`TIFF image data, big-endian, direntries=6`, the two resolutions, `GPS-Data`), and last `baseline, precision 8, 1200x924, components 3`. The words `GPS-Data` already say that the position is inside the file.

```
grid_dump: JPEG image data, JFIF standard 1.01, aspect ratio, density 0x0, segment length 16, Exif Standard: [TIFF image data, big-endian, direntries=6, xresolution=86, yresolution=94, resolutionunit=1, GPS-Data], baseline, precision 8, 1200x924, components 3
```

<div align="center">
<img src="assets/jpeg-markers.svg" alt="The header of the JPEG drawn to scale as a band of segments with a table of markers, lengths and next positions, and the sizes of the four parts of the file" width="100%"/>
</div>

> **Figure 7.** The header of the repaired file as a chain of segments, using the bytes of Figures 3 and 4: each marker (`FF` and a code) is followed by its length, and the next marker starts at the position plus 2 plus that length. The chain runs from `0x0` to `0x32B`, and the numbers 1200 × 924 and 3 components of Figure 6 come from the `FF C0` frame header (`08 03 9C 04 B0 03`). At the bottom, the file adds up: 811 bytes of header, 599,776 bytes of picture data, 272 bytes of zip and 39 bytes of note make 600,898.

The file was repaired and opened as a picture of a power substation, with a caption burned into the image itself:

![Repaired image showing a power plant with the text OPERATION-BLACKOUT](images/06_opened_image_operation_blackout.png)

> **Figure 8.** The image viewer shows the picture and its properties: size 1200 × 924 pixels, type JPEG image, file size 600.9 kB, folder Desktop, date Tue, 15 December 2026 and time 03:47:22. The red caption `OPERATION-BLACKOUT` is drawn near the bottom edge of the picture. The 600.9 kB is the whole file, so it also counts the zip and the note that Task 4 will find behind the picture.

**Question: What did the bandits name this operation?**
**Answer: `OPERATION-BLACKOUT`**

---

## Task 3: What the File Remembers

With the file repaired, its EXIF metadata was read directly:

```bash
exiftool -DateTimeOriginal -c "%.6f" -GPSPosition grid_dump
```

![exiftool output showing Date/Time Original and GPS Position](images/07_exiftool_datetime_gps.png)

> **Figure 9.** The `-c "%.6f"` switch asks for the position in decimal degrees with six decimals, so the output reads `51.507400 N, 0.127800 W` and not degrees, minutes and seconds. The date line reads `2026:12:15 03:47:22`, the same value that was visible in the ASCII column of Figure 3.

```
Date/Time Original              : 2026:12:15 03:47:22
GPS Position                    : 51.507400 N, 0.127800 W
```

**Question: What is the original date and time the photo was taken?**
**Answer: `2026:12:15 03:47:22`**

Converting the GPS position to map-ready decimal coordinates (latitude, longitude, with a minus sign for West/South values):

```
51.507400, -0.127800
```

Pasting this into a mapping service drops a pin in central **London**, United Kingdom (near Westminster).

<div align="center">
<img src="assets/exif.svg" alt="A calendar page and a clock showing the time stamp, the conversion of the GPS position from degrees minutes seconds to decimal, and a small plane with a pin west of the zero meridian" width="100%"/>
</div>

> **Figure 10.** The two values of Figure 9 drawn out. On the left, the date as a calendar page (a Tuesday, computed from the date) and a clock whose hands are computed from 03:47:22. In the middle, the same position in degrees, minutes and seconds (computed: 51° 30′ 26.64″ N, 0° 7′ 40.08″ W) and the decimal form with the sign rule for West. On the right, a plane with a pin at 51.5074, −0.1278: it is not a real map, only a frame with the zero meridian, and the pin sits about 8.9 km west of it (computed, approximate). Both values are fields inside the file that anyone can write, so they are leads and not proof.

**Question: Which city do the GPS coordinates point to?**
**Answer: `London`**

---

## Task 4: The Bandits' Hidden Stash

### Step 1: Search for hidden text

```bash
strings grid_dump | tail -30
```

![strings output revealing a hidden filename and a password note](images/08_strings_vault_key.png)

> **Figure 11.** The last 30 printable strings of the file. Most are noise from the compressed picture data. Near the end `orders.txt` appears twice, each time followed by short fragments (`UT`, `jux`) that probably belong to the zip's extra fields, and the very last line is the note `GETBandits note: vault key is bl4ck0ut`.

Among the raw image data, two things stood out: the filename `orders.txt` appearing inside the image (strongly suggesting a hidden file), and a plaintext note:

```
GETBandits note: vault key is bl4ck0ut
```

**Question: What password did you find hidden inside the file?**
**Answer: `bl4ck0ut`**

### Step 2: Confirm the hidden file with binwalk

```bash
binwalk grid_dump
```

![binwalk output showing an encrypted Zip archive embedded in the JPEG](images/09_binwalk_zip_archive.png)

> **Figure 12.** Four lines of results, wrapped by the terminal: the JPEG at offset `0`, the TIFF block at `30` (`0x1E`), a zip archive at `600587` (`0x92A0B`), and `End of Zip archive` at `600837` (`0x92B05`) with a footer of 22 bytes. The zip entry is `orders.txt`, 86 bytes compressed and 75 bytes uncompressed, and the description says `encrypted`.

```
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             JPEG image data, JFIF standard 1.01
30            0x1E            TIFF image data, big-endian, offset of first image directory: 8
600587        0x92A0B         Zip archive data, encrypted at least v2.0 to extract, compressed size: 86, uncompressed size: 75, name: orders.txt
600837        0x92B05         End of Zip archive, footer length: 22
```

The JPEG and TIFF entries are just the normal image and its metadata. The real finding is the **encrypted Zip archive** buried at offset `0x92A0B`, containing a file named `orders.txt`.

**Question: According to binwalk, what type of file is hidden inside the image?**
**Answer: `Zip`**

### Step 3: Extract the hidden archive

Since the archive was encrypted, the password recovered from `strings` was supplied directly:

```bash
unzip -P bl4ck0ut grid_dump
cat orders.txt
```

![unzip extracting orders.txt and cat showing its contents](images/10_unzip_orders_txt.png)

> **Figure 13.** `unzip` finds the archive inside `grid_dump` and warns that there are `600587 extra bytes at beginning or within zipfile`, then goes on (`attempting to process anyway`) and inflates `orders.txt`. `cat` prints the order: the C2 server and the instruction to disable the grid lockout.

```
Archive:  grid_dump
warning [grid_dump]:  600587 extra bytes at beginning or within zipfile
  (attempting to process anyway)
  inflating: orders.txt

GET Bandits C2 server: 10.10.13.37 | disable grid lockout to restore power
```

<div align="center">
<img src="assets/stash.svg" alt="The last 311 bytes of the file drawn to scale with the zip archive and the password note, an evidence bag for orders.txt with the password tag, and the terminal output of unzip" width="100%"/>
</div>

> **Figure 14.** The last 311 bytes of the file to scale. The zip runs from 600,587 to 600,859 (272 bytes, with the 22-byte end record starting at 600,837), and the 39-byte note (the text plus a newline) follows it, which ends exactly at the file size 600,898 of Figure 3. The number in `unzip`'s warning is the same 600,587 as binwalk's offset: the picture data in front of the zip. The decrypted text is 74 characters plus a newline, 75 bytes, as binwalk said.

**Question: What is the IP address of the GET Bandits' control server?**
**Answer: `10.10.13.37`**

**Question: What must be disabled to restore the power?**
**Answer: `grid lockout`**

---

## Summary of the Investigation

1. The recovered file `grid_dump` had its magic bytes wiped, so `file` reported it as unrecognized `data`.
2. Inspecting the raw bytes with `xxd` revealed surviving JFIF/Exif text markers, identifying it as a JPEG image despite the missing signature.
3. The full 3-byte JPEG signature (`FF D8 FF`) was restored at offset 0 using a hex editor (GHex), after which the file opened normally, revealing the operation codename **OPERATION-BLACKOUT** written into the image.
4. EXIF metadata (`exiftool`) revealed exactly when the photo was taken (`2026:12:15 03:47:22`) and, via its GPS coordinates (`51.507400, -0.127800`), that the bandits were operating from **London**.
5. `strings` uncovered a hidden filename (`orders.txt`) and a plaintext password note (`vault key is bl4ck0ut`).
6. `binwalk` confirmed an **encrypted Zip archive** concealed inside the JPEG's raw bytes.
7. Extracting it with the recovered password revealed the bandits' command-and-control IP (`10.10.13.37`) and the final instruction needed to restore the town's power: disabling the **grid lockout**.

## Final Answers

| Task | Question | Answer |
|---|---|---|
| 2 | Initial `file` report (before repair) | `data` |
| 2 | True file type | `JPEG image` |
| 2 | Restored magic byte signature | `FF D8 FF` |
| 2 | Operation name | `OPERATION-BLACKOUT` |
| 3 | Original date/time | `2026:12:15 03:47:22` |
| 3 | City from GPS coordinates | `London` |
| 4 | Hidden archive password | `bl4ck0ut` |
| 4 | Type of file hidden inside the image | `Zip` |
| 4 | GET Bandits' C2 server IP | `10.10.13.37` |
| 4 | What must be disabled to restore power | `grid lockout` |

<div align="center">
<img src="assets/board.svg" alt="A case board with ten kraft paper tags pinned in order and joined by a red string, from the first file type to the grid lockout" width="100%"/>
</div>

> **Figure 15.** The ten answers of the table pinned on a case board in the order they were found: the first four from the repair (Task 2), two from the metadata (Task 3) and four from the hidden stash (Task 4). The last tag, `grid lockout`, is the instruction found in `orders.txt`.

## Tools Used

`file`, `xxd`, `ghex` (GUI hex editor), `exiftool`, `strings`, `binwalk`, `unzip`.

> [!WARNING]
> Unwrap the Evidence is a TryHackMe training room. Use these techniques only on files and systems you are authorised to examine.

---

<div align="center">

**exploitcartel ⚡ the best hiding place is behind the picture**

</div>
