##! Pulls the exercise_run_id out of Red's HTTP traffic into http.log.
##!
##! Red tags each request with an X-Exercise-Run-Id header, or with a
##! "run-NNNN" token in the User-Agent when it cannot set headers. This is the
##! first-choice run-id join in the Blue normalizer (see the master plan, §3).

module PandemoniumRunId;

export {
	## Header Red sets on every request, upper-cased as Zeek reports it.
	const header_name = "X-EXERCISE-RUN-ID" &redef;
	## Red's attack-stage header (SRS M01-03), kept for scoring only.
	const stage_header_name = "X-ATTACK-STAGE" &redef;
	## Same pattern as contracts/schemas/common.schema.json.
	const run_id_pattern = /run-[0-9]{4,}/ &redef;
}

redef record HTTP::Info += {
	exercise_run_id: string &log &optional;
	attack_stage: string &log &optional;
};

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string) &priority=3
	{
	if ( ! is_orig || ! c?$http )
		return;

	if ( name == header_name )
		{
		local hits = find_all_ordered(value, run_id_pattern);
		if ( |hits| > 0 )
			c$http$exercise_run_id = hits[0];
		}
	else if ( name == stage_header_name )
		{
		if ( /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/ == value )
			c$http$attack_stage = to_lower(value);
		}
	else if ( name == "USER-AGENT" && ! c$http?$exercise_run_id )
		{
		local ua_hits = find_all_ordered(value, run_id_pattern);
		if ( |ua_hits| > 0 )
			c$http$exercise_run_id = ua_hits[0];
		}
	}
