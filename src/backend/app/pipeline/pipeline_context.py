class PipelineContext:

    def __init__(self, raw_event):

        self.raw_event = raw_event

        self.parsed_event = None

        self.normalized_event = None

        self.features = None

        self.vector = None

        self.input_type = None