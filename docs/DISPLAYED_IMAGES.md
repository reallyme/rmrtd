<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG5 and DG7 displayed images

DG5 stores displayed portraits under tag `5F40`. DG7 stores displayed signatures
or marks under tag `5F43`. RMRTD checks the image count, contents, and exact
container length, and retains the encoded image bytes in protected owners.
DG6 is reserved and returns an unsupported data-group result.

JPEG/JFIF and JPEG2000 inspection checks the supported header and container
profiles. Pixel decoding and rendering require a separate bounded decoder.

See [ICAO Doc 9303 Part 10, sections 4.7.5–4.7.7](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf),
[ITU-T T.81](https://www.w3.org/Graphics/JPEG/itu-t81.pdf), and
[ITU-T T.800](https://www.itu.int/rec/T-REC-T.800-201906-S).

## Fixture provenance


The six permanent images are original synthetic 2-by-2 rasters. The PGM source has
sample bytes `00 40 80 FF`; the RGB PPM source has red, green, blue and white pixels
in row order. They contain no holder evidence. libjpeg-turbo 3.2.1 produced JPEGs
with quality 90 and baseline coding; the progressive fixture deliberately uses
progressive coding. OpenJPEG 2.5.4 produced reversible single-resolution gray
JP2/raw codestream and RGB JP2 (`-n 1`, with `-mct 0` for RGB).
Independent `djpeg` and `opj_decompress` runs decoded the fixtures before the Rust
header assertions were accepted. Neither tool is a product-test dependency.

| Fixture under `vectors/positive` | SHA-256 |
| --- | --- |
| `displayed_gray.jpg` | `7be63114cb8f9d9e75ab96ebf2111760a45190ff3df2a3aa78f9623a586f053a` |
| `displayed_gray.jp2` | `67d1e2cc38bf8ba7bb41b39648babc6202851f70c35a69e068345b08bd69241b` |
| `displayed_gray.j2k` | `3b3d2b0d0f91dd4f069224aa39037c778175ba8e88f916427fd207a9fba0d0a0` |
| `displayed_rgb.jpg` | `8adcd050d1e69db6239a932a8b26f1b2b7c797531969efb2c8796ab34e4b7729` |
| `displayed_rgb.jp2` | `7f7208e890ded4f76c35696f87bce32d7e174ab31e3ba58e4816972604b80a18` |
| `displayed_progressive.jpg` | `6202f910b24cdfca15951521522311e07f8039030abb5d03e4019f06e98d8261` |
