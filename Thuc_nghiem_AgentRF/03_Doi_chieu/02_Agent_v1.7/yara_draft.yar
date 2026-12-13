import "hash"

rule AgentRF_Exact_b31b65e2b2d2f93d {
    meta:
        status = "draft"
        scope = "exact_sample"
    condition:
        hash.sha256(0, filesize) == "b31b65e2b2d2f93d9ed3855933ea0efb3305ada9b8784fefa8a548012c8dde67"
}
