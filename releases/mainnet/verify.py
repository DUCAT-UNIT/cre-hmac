"""Rebuild one Ducat CRE release and optionally check the current Ethereum registry."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

OWNER = "0x6970d0e3F2bAB21C82d670335E180f12D9Cd1f84"
REGISTRY = "0x4Ac54353FA4Fa961AfcC5ec4B118596d3305E7e5"
GET = "getWorkflow(address,string,string)((bytes32,address,uint64,uint8,string,string,string,string,bytes,string))"


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", help="Ethereum mainnet RPC URL for a live check with Foundry cast")
    args = parser.parse_args()
    os.chdir(Path(__file__).resolve().parent)
    expected = json.loads(Path("hashes.json").read_text())
    for name in ("CRE_ETH_PRIVATE_KEY", "CRE_API_KEY", "GOFLAGS", "GOTOOLCHAIN"):
        os.environ.pop(name, None)
    os.environ.update(GOWORK="off", GOENV="off", NO_COLOR="1")
    output = run("cre", "workflow", "hash", "./mainnet", "-T", "mainnet",
                 "--public_key", OWNER, "--public-env", "./mainnet/.env.public",
                 "--env", os.devnull, "--non-interactive")
    print(output, flush=True)
    for name in ("Binary", "Config", "Workflow"):
        values = re.findall(rf"^\s*{name} hash:\s*([a-f0-9]{{64}})\s*$", output, re.M)
        if values != [expected[name]]:
            raise SystemExit(f"{name} hash mismatch or missing CLI output")
    print("Source matches the packaged release hashes.")
    if not args.rpc:
        print("Registry not queried. Use --rpc URL to check the current deployment.")
        return

    def cast(*parts):
        return run("cast", *parts, "--rpc-url", args.rpc)

    if cast("chain-id") != "1":
        raise SystemExit("Expected Ethereum mainnet")
    block = cast("block-number")
    row, = json.loads(cast("call", REGISTRY, GET, OWNER, "mainnet", "mainnet",
                           "--block", block, "--json"))
    print(f"Ethereum block {block}, registry workflow {row[0]}, status {row[3]}")
    if (row[0] != "0x" + expected["Workflow"] or row[1].lower() != OWNER.lower()
            or int(row[3]) != 0 or row[4] != "mainnet" or row[7] != "mainnet"
            or row[9] != "zone-a"):
        raise SystemExit("Source does not match the active Ducat mainnet deployment")
    print("Verified against the active workflow in the Ethereum registry.")


if __name__ == "__main__":
    main()
