"""The test volume with the Linux Python probe (out/linux-probe/boot.fat).

`python-probe` and its root file system are in no ramdisk (60 MiB of test content, which
the ramdisk's slot has no room for): `cargo xtask build` writes them, with the ramdisk it
just built, to this boot volume. A test that runs `python-probe` on the plain image adds
`*dev_volume.args(OUT)` to QEMU's arguments and the node boots from the volume instead
(the system disk stays its data disk, as with the other probe volumes).
"""


def args(out):
    """QEMU's arguments for the volume; none when it was not built (no out/linux/python-probe)."""
    volume = out / 'linux-probe' / 'boot.fat'
    if not volume.exists():
        return []
    return ['-drive', f'if=none,id=linux-probe,format=raw,snapshot=on,file={volume}', '-device', 'ide-hd,drive=linux-probe,bootindex=0']
