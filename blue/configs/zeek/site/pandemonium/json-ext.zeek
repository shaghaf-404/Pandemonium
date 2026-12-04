##! Adds _path and _sensor to every log line.
##!
##! JSON logs do not say which log they came from once they leave the file
##! (for example inside Wazuh), so every record carries its own path. The
##! sensor name comes from ZEEK_SENSOR_NAME (default "zeek").

module PandemoniumExt;

export {
	type Ext: record {
		path: string &log;
		sensor: string &log;
	};
}

global sensor_name = "zeek";

event zeek_init() &priority=10
	{
	local env = getenv("ZEEK_SENSOR_NAME");
	if ( env != "" )
		sensor_name = env;
	}

function ext(path: string): Ext
	{
	return Ext($path=path, $sensor=sensor_name);
	}

redef Log::default_ext_func = ext;
redef Log::default_ext_prefix = "_";
