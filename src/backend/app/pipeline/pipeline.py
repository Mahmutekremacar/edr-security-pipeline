class Pipeline:

    def __init__(self, stages):

        self.stages = stages

    def execute(self, context):

        current = context

        for stage in self.stages:

            current = stage.process(
                current
            )

        return current