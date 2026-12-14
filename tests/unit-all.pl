#!/usr/bin/env perl

use strict;
use warnings;
use POSIX qw(EXIT_SUCCESS EXIT_FAILURE);

my $rc = EXIT_SUCCESS;

my @tests = (
    ["unit_addr"],
    ["unit_base64"],
    ["unit_cmd_dealias"],
    ["unit_cmd_host"],
    ["unit_cmd_http"],
    ["unit_cmd_owamp"],
    ["unit_cmd_ping"],
    ["unit_cmd_sniff"],
    ["unit_cmd_sting"],
    ["unit_cmd_tbit"],
    ["unit_cmd_trace"],
    ["unit_cmd_tracelb"],
    ["unit_cmd_udpprobe"],
    ["unit_config", "check ."],
    ["unit_dl_filter_compile"],
    ["unit_dl_parse_arp"],
    ["unit_dl_parse_ip"],
    ["unit_fds"],
    ["unit_heap"],
    ["unit_host_rr_list"],
    ["unit_http_lib"],
    ["unit_huffman"],
    ["unit_icmpext"],
    ["unit_json"],
    ["unit_libscamperctrl"],
    ["unit_options"],
    ["unit_osinfo"],
    ["unit_ping_dup"],
    ["unit_ping_lib"],
    ["unit_prefixtree"],
    ["unit_probe_build"],
    ["unit_rxifd_h3_request"],
    ["unit_splaytree"],
    ["unit_string"],
    ["unit_text"],
    ["unit_timeval"],
    ["unit_trace_dup"],
    ["unit_warts", "check ."],
    );
foreach my $test (@tests)
{
    my $cmd = "./" . join(' ', @{$test});
    my @out;
    open(CMD, "$cmd |") or die "could not run $test->[0]";
    while(<CMD>)
    {
	chomp;
	push @out, $_;
    }
    close CMD;

    if(scalar(@out) == 0)
    {
	$rc = EXIT_FAILURE;
	printf "%-24s %s\n", $test->[0], "no output";
    }
    else
    {
	$rc = EXIT_FAILURE if(scalar(@out) != 1 || $out[0] ne "OK");
	foreach my $out (@out)
	{
	    printf "%-24s %s\n", $test->[0], $out;
	}
    }
}

exit $rc;
