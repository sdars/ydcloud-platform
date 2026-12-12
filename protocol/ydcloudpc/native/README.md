# Native SPICE codec helper

`libspicecodec.so` is built from the QUIC decoder in spice-common.  It is a
stateless pixel-codec helper: it accepts one compressed image and returns raw
pixels, and it contains no network, authentication, UI, or vendor-client code.
The LZ and GLZ decoders are implemented directly in `spice_codecs.py`.

Rebuild with:

```sh
./build.sh
```

The checked-in sources retain their upstream LGPL notice; see
`COPYING.spice-common`.
