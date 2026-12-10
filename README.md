# `scrambler`

Scramble binary files. Not intended as a replacement for vetted
encryption standards. For learning purposes only.

To encrypt:

```sh
scrambler -k KEYFILE -o CIPHER -e PLAIN
```

To decrypt:

```sh
scrambler -k KEYFILE -o PLAIN CIPHER
```

To generate a key:

```sh
scrambler --gen-key -o KEYFILE
```

&copy; 2026 Vincent Yanzee J. Tan. Licensed under MIT License.
