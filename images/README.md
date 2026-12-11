# Keel base image

`build-base-image.sh` layers a verified harness and the public Keel CA onto a
pinned Linux initramfs. It downloads nothing. You supply every input together
with its SHA-256 digest:

```sh
images/build-base-image.sh \
  BASE_INITRAMFS BASE_SHA256 \
  HARNESS.tar.gz HARNESS_SHA256 \
  KEEL_CA.pem CA_SHA256 \
  OUTPUT.cpio.gz
```

The script extracts the harness archive under `/opt/keel/harness`. The archive
must provide executable `bin/keel-harness` and `bin/git` files. The script
rejects absolute paths, parent traversal, special files, hard links, and
symbolic links that escape the archive.

At boot, the image does these steps in order:

1. It submits the existing network preflight before it configures synthetic
   networking.
2. It maps `10.0.0.1` to loopback and answers DNS A queries with that address.
3. It relays ports 80 and 443 only to host vsock port 5001.
4. It relays Git smart HTTP on port 9418 only to host vsock port 5002.
5. It installs the public CA and the standard client trust-store variables.
6. It rewrites the `origin` of `/workspace` to
   `http://10.0.0.1:9418/origin` before it launches the harness.

The CA private key is never an image input. The output uses stable ordering,
metadata, inode numbers, and gzip headers, so identical inputs produce
byte-identical images.
