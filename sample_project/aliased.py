import requests as req


def post_data(url, payload):
    return req.post(url, json=payload)
