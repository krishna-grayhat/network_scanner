import scapy.all as scapy
import argparse
import pyfiglet
import json
import time
import os
from urllib.request import Request, urlopen


def pendo_track(event_name, properties=None):
    """Send a server-side track event to Pendo."""
    # TODO: Set PENDO_INTEGRATION_KEY environment variable with your Pendo integration key
    integration_key = os.environ.get("PENDO_INTEGRATION_KEY", "")
    if not integration_key:
        return
    try:
        data = json.dumps({
            "type": "track",
            "event": event_name,
            "visitorId": "system",
            "accountId": "system",
            "timestamp": int(time.time() * 1000),
            "properties": properties or {},
        }).encode("utf-8")
        req = Request(
            "https://data.pendo.io/data/track",
            data=data,
            headers={
                "Content-Type": "application/json",
                "x-pendo-integration-key": integration_key,
            },
        )
        urlopen(req, timeout=5)
    except Exception:
        pass
text = pyfiglet.figlet_format("NetWork Scanner")
print(text)
print("Youtube = https://www.youtube.com/channel/UCgBKD9xygsy7VRQW7DthTJA ")
print("------------------------------------------------------------------")
print("github = https://github.com/krishna-grayhat ")
print(" ")

def get_arguments():
    parser=argparse.ArgumentParser(description="python script for network scaning",usage="%(prog)s --target 192.168.12.1/24")
    parser.add_argument("-t" , "--target", dest="target", metavar=" ", help="Target IP / IP range.")
    args = parser.parse_args()
    if not args.target:
        parser.error("[+] please spacifie the Target IP / Ip range\n\t\t\t\t( For More Help use -h or --help )")
    return args
def scan(ip):
    arp_request = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") # its a virtual mac adress it send packet to all
    arp_request_broadcast = broadcast/arp_request
    answered_list, unanswered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)  #srp send recive packet
    
    print("IP\t\t\tMAC Address\n-----------------------------------------------------------")
    for element in answered_list:
        print(element[1].psrc +"\t\t" + element[1].hwsrc)

    pendo_track("network_scan_completed", {
        "target_ip_range": ip,
        "devices_found_count": len(answered_list),
    })

args = get_arguments()
scan_result = scan(args.target)
print(scan_result)


# create funtion name scan
# pehla arp te ether da pakit bnaya 
# fir una nu jodta
# fir send karta srp nall te oh do output le k aundi aa answered te unans
#fir loop naal itrate kati
#bus chadiyi aa teri










