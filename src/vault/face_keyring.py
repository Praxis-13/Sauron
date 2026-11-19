"""Private subprocess for the desktop Secret Service. Secrets travel through pipes."""
import sys

try:
    import secretstorage
    from secretstorage.collection import Collection
    from secretstorage.exceptions import ItemNotFoundException
except ImportError:
    sys.exit("Face unlock needs python3-secretstorage and a desktop Secret Service keyring.")

def main(action, vault):
    # The lookup key keeps its original value so saved passwords keep working.
    attributes = {"application": "ScreenGuard", "purpose": "face-unlock", "vault": vault}
    with secretstorage.dbus_init() as bus:
        try:
            collection = Collection(bus)
        except ItemNotFoundException:
            if action == "forget":
                return
            if action != "store":
                sys.exit("Set up face unlock in Settings first.")
            collection = secretstorage.get_default_collection(bus)
        if collection.is_locked() and collection.unlock():
            sys.exit("The desktop keyring is locked.")
        if action == "store":
            value = sys.stdin.buffer.read()
            collection.create_item("BeauCold directory password", attributes, value, replace=True)
            return
        items = list(collection.search_items(attributes))
        if action == "forget":
            for item in items:
                item.delete()
        elif action == "read":
            if len(items) != 1:
                sys.exit("Set up face unlock in Settings first.")
            sys.stdout.buffer.write(items[0].get_secret())
        else:
            sys.exit("Invalid keyring operation.")

try:
    main(*sys.argv[1:])
except Exception as exc:
    sys.exit(f"Desktop keyring unavailable ({type(exc).__name__}). Use your directory password.")
