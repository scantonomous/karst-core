from kfcli import greet


def handler(event, context):
    return greet(event.get("name", "world"))
