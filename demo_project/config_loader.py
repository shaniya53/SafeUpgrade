import yaml
import requests


def load_config(filepath):
    with open(filepath, "r") as f:
        # Old, unsafe usage - yaml.load() without a Loader argument
        # was a real, famous vulnerability (arbitrary code execution)
        data = yaml.load(f)
    return data


def fetch_remote_status(url):
    response = requests.get(url)
    return response.status_code
