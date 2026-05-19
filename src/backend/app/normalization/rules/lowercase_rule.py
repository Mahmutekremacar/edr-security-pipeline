class LowercaseRule:

    def apply(self, event):

        normalized = {}

        for key, value in event.items():

            if isinstance(value, str):

                normalized[key] = (
                    value.lower()
                )

            else:

                normalized[key] = value

        return normalized