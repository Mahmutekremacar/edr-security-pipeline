import json


class JsonParser:

    def parse(self, raw_event):

        if isinstance(raw_event, dict):

            return raw_event

        return json.loads(raw_event)