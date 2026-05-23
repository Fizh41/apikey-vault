"""CLI for APIKey Vault."""
import argparse, sys, getpass
from .vault import Vault, VAULT_DIR, AUDIT_FILE

def get_vault(): return Vault.master_key(getpass.getpass("Master password: "))

def main():
    parser = argparse.ArgumentParser(description="APIKey Vault")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("init")
    sub.add_parser("list")
    sp = sub.add_parser("set"); sp.add_argument("name"); sp.add_argument("value"); sp.add_argument("--provider", default=""); sp.add_argument("--rotate-days", type=int, default=0)
    gp = sub.add_parser("get"); gp.add_argument("name")
    sub.add_parser("audit"); sub.add_parser("export"); sub.add_parser("check-rotation")
    args = parser.parse_args()
    if args.command == "init": VAULT_DIR.mkdir(exist_ok=True); print(f"Vault initialized at {VAULT_DIR}")
    elif args.command == "set": v = get_vault(); v.set(args.name, args.value, provider=args.provider, rotate_days=args.rotate_days); print(f"Key '{args.name}' stored.")
    elif args.command == "get": v = get_vault(); val = v.get(args.name); print(val if val else f"Key '{args.name}' not found.")
    elif args.command == "list":
        for k in get_vault().list_keys(mask=True): print(f"  {k['name']}: {k['value']} ({k['provider']})")
    elif args.command == "export": print(get_vault().export_env())
    elif args.command == "audit": print(AUDIT_FILE.read_text() if AUDIT_FILE.exists() else "No audit log.")
    elif args.command == "check-rotation": needs = get_vault().needs_rotation(); print(f"Keys needing rotation: {needs}" if needs else "All keys current.")
    else: parser.print_help()

if __name__ == "__main__": main()
