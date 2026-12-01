"""Current scanner/grade contracts and the selective migration boundary."""

SEMANTIC_CONTRACT = "js-sus-scan/v9"
PREVIOUS_SEMANTIC_CONTRACT = "js-sus-scan/v8"
ANALYSIS_CONTRACT = "safe-deob+sus/v6"
PREVIOUS_ANALYSIS_CONTRACT = "safe-deob+sus/v5"

# Both old and new direct-table decoder signals require a computed member
# with a bare identifier receiver and a nonliteral index. The unchanged raw
# indexed_lookup detector records every such expression. Include old positive
# signals as a defensive migration boundary, even for inconsistent old rows.
# No other signal or scoring rule changes in this scanner revision.
UNAFFECTED_SCANNER_ROW = """raw_signal_kinds_json NOT LIKE '%"indexed_lookup"%'
    AND raw_signal_kinds_json NOT LIKE '%"direct_table_decoder"%'"""
