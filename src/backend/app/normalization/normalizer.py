from app.normalization.rules.field_mapping_rule import (
    FieldMappingRule
)

from app.normalization.rules.ip_rule import (
    IPRule
)

from app.normalization.rules.lowercase_rule import (
    LowercaseRule
)

from app.normalization.rules.path_rule import (
    PathRule
)

from app.normalization.rules.timestamp_rule import (
    TimestampRule
)


class Normalizer:

    def __init__(self):

        self.rules = [

            FieldMappingRule(),

            LowercaseRule(),

            PathRule(),

            TimestampRule(),

            IPRule()
        ]

    def normalize(self, event):

        current = event

        for rule in self.rules:

            current = rule.apply(
                current
            )

        return current