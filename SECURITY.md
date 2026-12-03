# Security policy

GadgetLens runs locally with access to USB, Bluetooth, the local network and connected phones, so we
take security reports seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead: the **Security** tab of
this repository > **Report a vulnerability**. Include what you found, how to reproduce it, and what an
attacker could do with it. We aim to reply within 7 days.

Examples of what we want to hear about:

- a way for text from a device, network or file (a Bluetooth name, an mDNS record, a USB descriptor, a
  firmware string) to make a tool act on its own — run a command or change a device without the user asking;
- a way around one of the hard safety stops: software-arming or spinning a flight controller's motors,
  writing ArduPilot/PX4 parameters, getting `fc_cli_write` to run a motor test or flash, defeating drone
  Remote ID/geofencing, scanning beyond the user's own network, or the installer's hash checks. (The full
  read-write build — adb shell, config writes — is intended, not a vulnerability; `--safe` turns it off.)
- anything that sends data off the user's computer.

## Supported versions

Only the newest release gets fixes. Upgrading is running the installer again.
