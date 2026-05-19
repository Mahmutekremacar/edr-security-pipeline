import xml.etree.ElementTree as ET


class XmlParser:

    def parse(self, raw_event):

        root = ET.fromstring(
            raw_event
        )

        return {

            child.tag: child.text

            for child in root
        }