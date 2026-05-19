from app.parser.parsers.json_parser import (
    JsonParser
)

from app.parser.parsers.xml_parser import (
    XmlParser
)

from app.parser.parsers.csv_parser import (
    CsvParser
)

from app.parser.parsers.raw_parser import (
    RawParser
)


class ParserFactory:

    def get_parser(self, raw_event):

        if isinstance(raw_event, dict):

            return JsonParser()

        if isinstance(raw_event, str):

            raw = raw_event.strip()

            if raw.startswith("{"):

                return JsonParser()

            if raw.startswith("<"):

                return XmlParser()

            if "," in raw:

                return CsvParser()

        return RawParser()