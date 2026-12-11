import json
import os

root_directory = "tests/unit/providers"


def pretty_print_json_file(file_path):
    try:
        with open(file_path, "rb") as file:
            existing = file.read()
            data = json.loads(existing)  # noqa: TID251

        formatted = (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()  # noqa: TID251
        if formatted == existing:
            return

        with open(file_path, "wb") as file:
            file.write(formatted)
            print(f"Formatted: {file_path}")
    except (OSError, ValueError) as e:
        print(f"Error processing {file_path}: {e}")


def main():
    for dirpath, _, filenames in os.walk(root_directory):
        if "test-fixtures/snapshots" in dirpath:
            for filename in filenames:
                if filename.endswith(".json"):
                    file_path = os.path.join(dirpath, filename)
                    pretty_print_json_file(file_path)

    print("JSON formatting complete.")


if __name__ == "__main__":
    main()
