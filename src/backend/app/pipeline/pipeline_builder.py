from app.pipeline.pipeline import (
    Pipeline
)

from app.pipeline.stages.parser_stage import (
    ParserStage
)

from app.pipeline.stages.normalization_stage import (
    NormalizationStage
)

from app.pipeline.stages.validation_stage import (
    ValidationStage
)

from app.pipeline.stages.feature_stage import (
    FeatureStage
)

from app.pipeline.stages.vectorization_stage import (
    VectorizationStage
)


def build_pipeline():

    return Pipeline([

        ParserStage(),

        NormalizationStage(),

        ValidationStage(),

        FeatureStage(),

        VectorizationStage()
    ])