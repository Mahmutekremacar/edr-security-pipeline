class Vectorizer:

    def vectorize(self, features):

        return [

            int(features["has_user"]),

            int(features["has_ip"]),

            int(features["has_process"])
        ]