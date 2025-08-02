import json
import sys
import re
from pathlib import Path


#produce MAP file with IDA PRO
#use this script to convert it to dd32 and use it in x32dbg

def parse_ida_map(map_path):
    labels = []
    module_name = Path(map_path).stem.lower()

    in_symbols = False
    pattern = re.compile(r'^\s*([0-9A-F]{4}):([0-9A-F]{8})\s+(\S+)$')

    with open(map_path, 'r') as f:
        for line in f:
            if 'Address' in line and 'Publics by Value' in line:
                in_symbols = True
                continue
            if in_symbols:
                match = pattern.match(line)
                if match:
                    seg = int(match.group(1), 16)
                    offset = int(match.group(2), 16)
                    name = match.group(3)

                    if seg == 1:  # Only process segment 0001
                        rva = offset  # Treat offset as RVA directly
                        labels.append({
                            "text": name,
                            "manual": False,
                            "module": module_name,
                            "address": f"{rva:#x}"
                        })

    return labels

def write_dd32(labels, output_path):
    db = {
        "labels": labels,
        "comments": [],
        "breakpoints": []
    }
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(db, f, indent=1)

def main():
    if len(sys.argv) != 3:
        print("Usage: python map_to_dd32_fixed2.py <input.map> <output.dd32>")
        return

    map_file = sys.argv[1]
    output_file = sys.argv[2]

    labels = parse_ida_map(map_file)
    print(f"[+] Parsed {len(labels)} symbols from {map_file}")

    write_dd32(labels, output_file)
    print(f"[+] Wrote {output_file}")

if __name__ == "__main__":
    main()
