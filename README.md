# EAP-5G LUA Dissector

A simple yet useful Wireshark Lua dissector for the EAP-5G protocol (Ref. 3GPP TS 24.502 V19.4.0).

## Overview

EAP-5G, defined in [3GPP TS 24.502](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=3371), is an EAP-Expanded (Vendor-ID 10415, Vendor-Type 3) protocol used by the UE and N3IWF/TNGF to exchange control information in the 5G Non-3GPP Access. Wireshark ships no native dissector for it, so EAP-5G packets normally show up only as generic EAP-Expanded data (see [screenshot folder](screenshots)). This dissector decodes the EAP-5G header and AN-Parameters, delegating the embedded NAS-PDU to Wireshark's built-in dissector for full 5G NAS decoding.

## Features

- Detects EAP-5G packets (EAP-Expanded, Vendor-ID 3GPP, Vendor-Type 3).
- Decodes all EAP-5G message types:
  - 5G-Start;
  - 5G-NAS (Request and Response);
  - 5G-Notification (Request and Response);
  - 5G-Stop.
- Decodes the following AN-Parameters and Extended-AN-Parameters:
  - Globally Unique AMF ID (GUAMI);
  - Selected PLMN ID;
  - Requested NSSAI (SST/SD);
  - Establishment Cause for Non-3GPP Access;
  - Selected NID;
  - UE Identity;
  - Onboarding Indication;
  - GUAMI Type;
  - TNGF IPv4/IPv6 Contact Info.
- Invokes Wireshark's `nas-5gs` dissector to decode the encapsulated 5G NAS-PDU.

## Installation

1. Copy `eap-5g.lua` into your Wireshark personal (or global) Lua plugins folder:

   | OS | Path |
   |---|---|
   | Linux (per-user) | `~/.local/lib/wireshark/plugins/` |
   | Linux (system-wide, Ubuntu/Debian) | `/usr/lib/x86_64-linux-gnu/wireshark/plugins/` |
   | macOS | `~/.config/wireshark/plugins/` |
   | Windows | `%APPDATA%\Wireshark\plugins\` |

   (You can check the exact plugin folder for your system under *Help > About Wireshark > Folders* in the Wireshark UI.)

2. Restart Wireshark, or reload Lua plugins via *Analyze > Reload Lua Plugins* (Ctrl+Shift+L).

## Usage

Just open a capture containing EAP-5G traffic (e.g., from [captures folder](captures)): the dissector runs automatically.

Note: For untrusted non-3GPP access (UE–N3IWF, NWu interface), EAP-5G is carried in encrypted IKEv2 messages: to decode it, add the IKE SA keys to the IKEv2 Decryption Table (*Edit > Preferences > Protocols > ISAKMP*).

### Display filters

All decoded fields are filterable, for example:

| Filter | Meaning |
|---|---|
| `eap5g` | All EAP-5G messages |
| `eap5g.message_id == 2` | 5G-NAS messages |
| `eap5g.message_id == 4` | 5G-Stop messages |
| `eap5g.an_parameter.type == 0x07` | Messages with the onboarding indication |
| `eap5g.plmn_id == "222-01"` | Messages with a given PLMN ID (GUAMI or selected PLMN ID) |
| `eap5g.guami.amf_region_id == 2` | Messages with a given AMF Region ID |
| `eap5g.guami_type == 2` | GUAMI derived from a 4G-GUTI |
| `eap5g.nssai.sst == 1` | Requested NSSAI containing SST 1 (eMBB) |
| `eap5g.nssai.sd == 0x000001` | Requested NSSAI containing a given SD |
| `eap5g.n3aec == 0` | Emergency registrations over non-3GPP access |
| `eap5g.ue_identity.type == 1` | UE identity provided as SUCI |
| `eap5g.tngf_ipv4 == 192.168.0.1` | 5G-Notification with a given TNGF IPv4 contact info |
| `eap5g.ext_an_parameter.type` | Messages with Extended-AN-parameters |

## License

Distributed under the MIT License — see [LICENSE](LICENSE).

## Contributing

Bug reports and pull requests are welcome.
