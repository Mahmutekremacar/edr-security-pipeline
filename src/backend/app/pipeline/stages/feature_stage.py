from app.features.feature_extractor import (
    FeatureExtractor
)


class FeatureStage:

    def __init__(self):

        self.extractor = FeatureExtractor()

    def process(self, context):

        context.features = (

            self.extractor.extract(
                context.normalized_event
            )
        )

        return context