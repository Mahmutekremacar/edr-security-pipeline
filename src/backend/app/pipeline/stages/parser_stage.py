from app.parser.parser_factory import (
    ParserFactory
)


class ParserStage:

    def __init__(self):

        self.factory = ParserFactory()

    def process(self, context):

        parser = self.factory.get_parser(
            context.raw_event
        )

        context.parsed_event = parser.parse(
            context.raw_event
        )

        context.input_type = (
            parser.__class__.__name__
        )

        return context