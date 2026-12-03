# tdx-init

A utility for secure disk encryption and SSH configuration in TDX (Trusted Domain Extensions) VMs.
Currently designed specifically for Flashbots BoB VMs.

## Functionality

- Allows VM operator to provision a VM with a searcher's SSH key
- Stores searcher's SSH key directly in LUKS2 header
- Automatically sets up persistent encrypted disk once searcher has provided a LUKS2 passphrase

## Usage

```
tdx-init wait-for-key     # Wait for SSH key via HTTP or extract from existing LUKS header
tdx-init set-passphrase   # Set up or mount an encrypted disk with passphrase
```

- `tdx-init wait-for-key` should be called during the init process (before anything requiring peristant storage is mounted)
- `tdx-init set-passphrase` should be called after the SSH key has been established directly by the searcher through an authenticated channel

## Searcher key

Only post-quantum hybrid `ssh-mldsa44-ed25519` keys are accepted (ML-DSA-44 + Ed25519, OpenSSH 10.6 or newer). Ed25519, RSA and ECDSA keys are rejected, both over HTTP and when read back from the LUKS header, so there is no fallback to classical-only signatures.

Create a key and register it with the VM (port 8080):

```
ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519
curl -X POST --data-binary @$HOME/.ssh/id_mldsa44_ed25519.pub http://<vm>:8080/
```

The request body is an OpenSSH public key line, `ssh-mldsa44-ed25519 <base64>`, optionally followed by a comment, at most 8 KiB. tdx-init checks the key's wire format and size, drops the comment, and writes `<type> <base64>` to:

- `/etc/searcher_key`
- `/home/searcher/.ssh/authorized_keys`, prefixed with the options in `/etc/tdx-init/key-options` (default `restrict`)
- the LUKS2 header token, when the disk is set up

A disk whose LUKS token holds a key of another type (for example a bare Ed25519 key from tdx-init v0.3.x) is refused and must be replaced with a new disk.

## Persistent disk

The first existing match of these globs is used as the persistent disk:

1. Patterns listed in `/etc/tdx-init/disk-glob` (one per line), if the file exists
2. `/dev/disk/by-path/*10`: Azure, SCSI LUN 10
3. `/dev/disk/by-id/google-data`: GCP
4. `/dev/disk/by-id/virtio-persistent`: bare-metal QEMU/libvirt, a virtio-blk disk with serial `persistent`

New disks use a 16 MiB LUKS2 header, a header MAC at byte offset 16 MiB, and encrypted data starting at 17 MiB with 4 KiB encryption sectors.
