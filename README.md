# ARP Spoof

A Python 3 tool to perform ARP spoofing between a target machine and a gateway, enabling a man-in-the-middle position.

## Requirements

```
pip install -r requirements.txt
```

## Usage

```bash
sudo python3 arp_spoof.py -t 192.168.1.5 -g 192.168.1.1
```

| Argument | Description |
|---|---|
| `-t`, `--target` | Target machine IP address |
| `-g`, `--gateway` | Gateway IP address |

## Notes

- Must be run as root (`sudo`)
- Enable IP forwarding so the target keeps internet access: `echo 1 > /proc/sys/net/ipv4/ip_forward`
- Press `CTRL+C` to stop — ARP tables are automatically restored
- Linux only
