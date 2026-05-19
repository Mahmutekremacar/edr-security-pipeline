from app.normalization.normalizer import (
    Normalizer
)


class NormalizationStage:

    def __init__(self):

        self.normalizer = Normalizer()

    def process(self, context):

        context.normalized_event = (

            self.normalizer.normalize(
                context.parsed_event
            )
        )

        return context