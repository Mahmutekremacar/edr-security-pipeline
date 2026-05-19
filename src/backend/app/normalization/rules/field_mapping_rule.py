FIELD_ALIASES = {

    "src_ip": "source_ip",

    "sourceip": "source_ip",

    "Image": "process"
}


class FieldMappingRule:

    def apply(self, event):

        normalized = {}

        for key, value in event.items():

            canonical_key = FIELD_ALIASES.get(
                key,
                key
            )

            normalized[
                canonical_key
            ] = value

        return normalized