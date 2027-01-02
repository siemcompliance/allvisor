# Third-party components

AllVisor uses these works. Each one keeps its own license, which prevails over the AllVisor license for that component.

## Included in this repository

| Component | Where | License | Changes |
|---|---|---|---|
| [noVNC](https://novnc.com) 1.7.0, with pako | `web/novnc` | MPL-2.0; pako MIT and Zlib. Texts in that folder | None |
| [Material Icons](https://github.com/google/material-design-icons), by Google | Drawings in `web/icons.js` | Apache-2.0, in `licenses/Apache-2.0.txt` | Paths copied; datastore, disk and bucket icons are our own |
| [go-nfs](https://github.com/willscott/go-nfs) | `gateway/go-nfs` | Apache-2.0, in that folder | Yes. Each changed file says so |
| [rclone](https://rclone.org) 1.76.1 | `gateway/rclone`, only a patch | MIT | The patch |

## The S3 gateway image

`app/image/s3-gateway.iso` is a small Linux system. These programs are separate works that travel together. The license texts of all of them are inside the image, in `licenses.txt`.

| Component | License | Source code |
|---|---|---|
| Linux 6.18.71, unmodified | GPL-2.0 | [linux-6.18.71.tar.xz](https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.71.tar.xz), configured with `gateway/image/kernel.config` |
| e2fsprogs 1.47.4 (`mke2fs`, `e2fsck`), unmodified | GPL-2.0 and others | [e2fsprogs v1.47.4](https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git) |
| glibc 2.39, the one of Ubuntu (2.39-0ubuntu8.14), unmodified, inside the two above | LGPL-2.1 | [Ubuntu's glibc](https://launchpad.net/ubuntu/+source/glibc) |
| `gateway`, by AllVisor, with rclone, go-nfs and other Go libraries | AllVisor License; its libraries MIT, BSD, Apache-2.0 and MPL-2.0 | `gateway/`, versions in `gateway/go.mod` |

`gateway/image/build-image.sh` rebuilds the image from those sources, with fixed versions and checksums. The exact Linux, e2fsprogs and glibc sources are in the release [gateway-sources](https://github.com/siemcompliance/allvisor/releases/tag/gateway-sources), so that they do not depend on other sites. Whoever redistributes the image must offer them too.

## Installed the first time AllVisor starts

They are downloaded from PyPI, unmodified, in a folder of their own. You can replace any of them there.

| License | Packages |
|---|---|
| MIT, MIT-0 | annotated-doc, annotated-types, anyio, argon2-cffi, argon2-cffi-bindings, asn1crypto, cbor2, cffi, fastapi, h11, pydantic, pydantic_core, PyOTP, pyspnego, PyYAML, scramp, sspilib (only on Windows), truststore, typing-inspection |
| BSD | click, idna, invoke, pg8000, pyasn1, pyasn1_modules, pycparser, python-dateutil, segno, starlette, uvicorn, webauthn, websockets |
| Apache-2.0 | bcrypt, cryptography (or BSD), opentelemetry-api, PyNaCl, pyOpenSSL, tzdata |
| LGPL | ldap3 (LGPL-3.0), paramiko (LGPL-2.1) |
| PSF-2.0 | typing_extensions |

## The Docker image

It is built on [Ubuntu 24.04](https://hub.docker.com/_/ubuntu), with Python, OpenSSH, tini and other packages of Ubuntu, unmodified, and the Python packages of the table above. Each one keeps its license, in `/usr/share/doc` and in `/opt/venv` inside the image. Their source code is in Ubuntu's archive (`apt-get source`), for each exact version, and at [Launchpad](https://launchpad.net/ubuntu). Some are under the GPL or the LGPL: you can copy, change and replace them.

The optional PostgreSQL is its own official image. Docker downloads it from its publishers.

## Images of Linux

AllVisor does not include them. If you create a VM with Linux ready to use, it downloads the official image from Ubuntu, Debian, Rocky Linux, AlmaLinux, CentOS, Fedora or openSUSE, each with its own licenses.

## Trademarks

VMware, ESXi, vSphere, VMware Tools and VMFS are trademarks of Broadcom. Proxmox is a registered trademark of Proxmox Server Solutions GmbH. Hyper-V and Windows are trademarks of Microsoft. XenServer is a trademark of Cloud Software Group. XCP-ng is a project of Vates. Nutanix is a trademark of Nutanix. oVirt, KVM and OpenShift are trademarks of Red Hat, Oracle Linux of Oracle, Harvester of SUSE, and Kubernetes and KubeVirt of The Linux Foundation. libvirt belongs to its community. Amazon S3 is a trademark of Amazon. The names are used only to say what AllVisor works with. No logo or image of theirs is included.
