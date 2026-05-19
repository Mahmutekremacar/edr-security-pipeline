from app.features.vectorizer import (
    Vectorizer
)


class VectorizationStage:

    def __init__(self):

        self.vectorizer = Vectorizer()

    def process(self, context):

        context.vector = (

            self.vectorizer.vectorize(
                context.features
            )
        )

        return context