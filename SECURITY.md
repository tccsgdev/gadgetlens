# Security policy

GadgetLens runs locally with access to USB, Bluetooth, the local network and connected phones, so we
take security reports seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead: the **Security** tab of
this repository > **Report a vulnerability**. Include what you found, how to reproduce it, and what an
attacker could do with it. We aim to reply within 7 days.

Examples of what we want to hear about:

- a way for text from a device, network or file (a Bluetooth name, an mDNS record, a USB descriptor, a
  firmware string) to make a tool run commands or write to a device;
- a way around a guard: adb's raw shell, the read-only flight-controller tools, own-network-only
  scanning, or the installer's hash checks;
- anything that sends data off the user's computer.

## Supported versions

Only the newest release gets fixes. Upgrading is running the installer again.
