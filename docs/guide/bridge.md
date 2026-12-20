---
description: Log in to websites with the post-quantum passkeys of the vault, through a security key that the bridge shows the computer.
---

# The bridge

The bridge has one job. It lets a browser see the passkeys of the vault as a security key. It makes a device with the name `kessl` on `/dev/uhid`, passes each request of the browser to the server, and gives the answer back. The server signs each login, and the bridge holds no key. You need the bridge only to log in to websites with passkeys.

With the bridge, a website that asks for an ML-DSA-65 passkey gets one, with PRF (the extension `hmac-secret`). A website or a browser that does not ask for ML-DSA gets an EdDSA or ES256 passkey. The security key offers ML-DSA-65, ML-DSA-44, EdDSA, and ES256, and it takes the first one in the list of the website.

The bridge is an optional part of the CLI, and it runs on Linux only. The binary of a release has it. A build from source needs the cargo feature `bridge`, as the page [Install](install.md) says.

The server must keep passkeys too. The server of a release and of the Nix package does. A server from source and a Worker need the cargo feature `passkey`, and without it, the server refuses every request of the bridge. The page [Run a server on Cloudflare Workers](server-workers.md#passkeys) says how a Worker gets it.

## Access to `/dev/uhid`

The account that runs the bridge needs read and write access to `/dev/uhid`. On NixOS, the [module](nixos.md) gives it. Debian, Ubuntu, Fedora, and Arch take these commands:

```sh
echo uhid | sudo tee /etc/modules-load.d/uhid.conf
echo 'KERNEL=="uhid", GROUP="fido", MODE="0660"' | sudo tee /etc/udev/rules.d/90-kessl-uhid.rules
sudo groupadd -f --system fido
sudo usermod -aG fido "$USER"
sudo udevadm control --reload
sudo modprobe uhid
sudo udevadm trigger --action=add --subsystem-match=misc --sysname-match=uhid
```

The first line loads the kernel module `uhid` at each boot, and the module makes `/dev/uhid`. The udev rule gives the device to the group `fido`. The module `programs.passless` of nixpkgs uses the same group and the same rule, so the two work on one machine. Log out and log in again, so that your account is in the group:

```sh
ls -l /dev/uhid                          # crw-rw---- 1 root fido ... /dev/uhid
id -nG                                   # lists fido
```

## Run it

```sh
kessl bridge
```

On its first start, the bridge pairs itself over the socket of the server on the same machine, with the access `sign`, so it holds no token that reads an entry. That first start needs the server running. For a server on another machine, pair the bridge first with a pairing URL of the access `sign`, as the page [Pair a client](pairing.md) says.

The bridge of the vault `default` makes the security key `kessl`, and the bridge of the vault `work` makes `kessl (work)`, so a browser shows which one it asks:

```sh
kessl bridge --vault work
```

The page [systemd](systemd.md) runs the bridge with the session of the user.

## A login

1. A website asks the browser for a passkey.
2. The browser sends a request to the security key `kessl`.
3. The bridge sends the request to the server.
4. The server finds the passkeys of the site in the vault, signs, and answers.
5. The bridge gives the answer to the browser, and the browser gives it to the website.

A locked server shows its prompt first, and the bridge keeps the browser waiting for two minutes. An unlocked server signs at once and asks for no touch and no security key PIN: the unlock is the one consent. A new passkey is an entry of the vault before the server answers.

When the vault holds no passkey for the site, the security key stays silent, as a security key that nobody touched does. So the browser can still use a passkey on a phone or on another security key.

The security key refuses the reset command, credential management, and U2F. Remove a passkey with `kessl rm`.
