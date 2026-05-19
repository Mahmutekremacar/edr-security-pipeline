class ValidationStage:

    REQUIRED_FIELDS = [
        "timestamp"
    ]

    def process(self, context):

        for field in self.REQUIRED_FIELDS:

            if field not in context.normalized_event:

                raise Exception(
                    f"missing field {field}"
                )

        return context