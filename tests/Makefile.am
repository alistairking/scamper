# $Id: Makefile.am,v 1.83 2026/11/08 01:02:32 mjl Exp $

AUTOMAKE_OPTIONS = subdir-objects

AM_CPPFLAGS = -I$(top_srcdir) -I$(top_srcdir)/scamper

noinst_PROGRAMS = \
	unit_addr \
	unit_base64 \
	fuzz_cmd_dealias \
	fuzz_cmd_host \
	fuzz_cmd_http \
	fuzz_cmd_owamp \
	fuzz_cmd_ping \
	fuzz_cmd_sniff \
	fuzz_cmd_sting \
	fuzz_cmd_tbit \
	fuzz_cmd_trace \
	fuzz_cmd_tracelb \
	fuzz_cmd_udpprobe \
	unit_cmd_dealias \
	unit_cmd_host \
	unit_cmd_http \
	unit_cmd_owamp \
	unit_cmd_ping \
	unit_cmd_sniff \
	unit_cmd_sting \
	unit_cmd_tbit \
	unit_cmd_trace \
	unit_cmd_tracelb \
	unit_cmd_udpprobe \
	unit_config \
	unit_dl_filter_compile \
	fuzz_dl_parse_arp \
	unit_dl_parse_arp \
	fuzz_dl_parse_ip \
	unit_dl_parse_ip \
	unit_fds \
	unit_heap \
	unit_huffman \
	fuzz_http_lib_chunked \
	fuzz_http_lib_hdrs \
	unit_http_lib \
	fuzz_host_rr_list \
	unit_host_rr_list \
	fuzz_icmp4_parse \
	fuzz_icmp6_parse \
	fuzz_icmpext_parse \
	unit_icmpext \
	unit_libscamperctrl \
	unit_json \
	unit_options \
	fuzz_osinfo \
	unit_osinfo \
	unit_ping_dup \
	unit_ping_lib \
	unit_prefixtree \
	unit_probe_build \
	fuzz_rxifd_h3_request \
	unit_rxifd_h3_request \
	unit_splaytree \
	unit_string \
	unit_text \
	unit_timeval \
	unit_trace_dup \
	unit_warts \
	fuzz_warts \
	fuzz_warts2json \
	fuzz_warts2text

noinst_LTLIBRARIES = \
	libcmdtest.la \
	libosinfotest.la \
	libscamperfiletest.la \
	libscamperctrltest.la

libcmdtest_la_CFLAGS = -DBUILD_ADDRCACHE -DCOMMON_CHECK_ADDR
libcmdtest_la_SOURCES = \
	../utils.c \
	../scamper/scamper_addr.c \
	../scamper/scamper_list.c \
	../scamper/scamper_options.c \
	../scamper/scamper_icmpext.c \
	../scamper/scamper_ifname.c \
	../scamper/scamper_dnp.c \
	../mjl_prefixtree.c \
	../mjl_splaytree.c \
	../mjl_list.c \
	common.c

libosinfotest_la_SOURCES = \
	../scamper/scamper_osinfo.c \
	../scamper/scamper_addr.c \
	../utils.c \
	../mjl_list.c \
	common.c

libscamperfiletest_la_LIBADD = @ZLIB_LIBS@ @LIBBZ2_LIBS@ @LIBLZMA_LIBS@ \
	@WINSOCK_LIBS@
libscamperfiletest_la_SOURCES = \
	../mjl_splaytree.c \
	../mjl_list.c \
	../mjl_splaytree_to_list.c \
	../utils.c \
	../scamper/scamper_file.c \
	../scamper/scamper_file_arts.c \
	../scamper/scamper_file_warts.c \
	../scamper/scamper_file_json.c \
	../scamper/scamper_addr.c \
	../scamper/scamper_list.c \
	../scamper/scamper_icmpext.c \
	../scamper/scamper_icmpext_lib.c \
	../scamper/scamper_ifname.c \
	../scamper/trace/scamper_trace.c \
	../scamper/trace/scamper_trace_warts.c \
	../scamper/trace/scamper_trace_text.c \
	../scamper/trace/scamper_trace_json.c \
	../scamper/trace/scamper_trace_lib.c \
	../scamper/ping/scamper_ping.c \
	../scamper/ping/scamper_ping_warts.c \
	../scamper/ping/scamper_ping_text.c \
	../scamper/ping/scamper_ping_json.c \
	../scamper/ping/scamper_ping_lib.c \
	../scamper/tracelb/scamper_tracelb.c \
	../scamper/tracelb/scamper_tracelb_warts.c \
	../scamper/tracelb/scamper_tracelb_text.c \
	../scamper/tracelb/scamper_tracelb_json.c \
	../scamper/tracelb/scamper_tracelb_lib.c \
	../scamper/dealias/scamper_dealias.c \
	../scamper/dealias/scamper_dealias_warts.c \
	../scamper/dealias/scamper_dealias_text.c \
	../scamper/dealias/scamper_dealias_json.c \
	../scamper/dealias/scamper_dealias_lib.c \
	../scamper/sting/scamper_sting.c \
	../scamper/sting/scamper_sting_warts.c \
	../scamper/sting/scamper_sting_text.c \
	../scamper/sting/scamper_sting_lib.c \
	../scamper/neighbourdisc/scamper_neighbourdisc.c \
	../scamper/neighbourdisc/scamper_neighbourdisc_warts.c \
	../scamper/neighbourdisc/scamper_neighbourdisc_json.c \
	../scamper/neighbourdisc/scamper_neighbourdisc_lib.c \
	../scamper/tbit/scamper_tbit.c \
	../scamper/tbit/scamper_tbit_warts.c \
	../scamper/tbit/scamper_tbit_text.c \
	../scamper/tbit/scamper_tbit_json.c \
	../scamper/tbit/scamper_tbit_lib.c \
	../scamper/sniff/scamper_sniff.c \
	../scamper/sniff/scamper_sniff_warts.c \
	../scamper/sniff/scamper_sniff_lib.c \
	../scamper/host/scamper_host.c \
	../scamper/host/scamper_host_warts.c \
	../scamper/host/scamper_host_json.c \
	../scamper/host/scamper_host_lib.c \
	../scamper/http/scamper_http.c \
	../scamper/http/scamper_http_warts.c \
	../scamper/http/scamper_http_lib.c \
	../scamper/udpprobe/scamper_udpprobe.c \
	../scamper/udpprobe/scamper_udpprobe_warts.c \
	../scamper/udpprobe/scamper_udpprobe_json.c \
	../scamper/udpprobe/scamper_udpprobe_lib.c \
	../scamper/owamp/scamper_owamp.c \
	../scamper/owamp/scamper_owamp_warts.c \
	../scamper/owamp/scamper_owamp_json.c \
	../scamper/owamp/scamper_owamp_lib.c

libscamperctrltest_la_CFLAGS = -DTEST_LIBSCAMPERCTRL
libscamperctrltest_la_SOURCES = \
	../lib/libscamperctrl/libscamperctrl.c \
	../mjl_splaytree.c \
	../mjl_list.c

unit_config_CFLAGS = $(AM_CFLAGS)
unit_config_SOURCES = unit_config.c \
	../scamper/scamper_config.c \
	../utils.c \
	common.c

fuzz_cmd_dealias_CFLAGS = -DFUZZ_DEALIAS -I$(top_srcdir)/scamper/dealias
fuzz_cmd_dealias_SOURCES = fuzz_cmd.c \
	../scamper/dealias/scamper_dealias.c \
	../scamper/dealias/scamper_dealias_cmd.c
fuzz_cmd_dealias_LDADD = libcmdtest.la

fuzz_cmd_host_CFLAGS = -DFUZZ_HOST -I$(top_srcdir)/scamper/host
fuzz_cmd_host_SOURCES = fuzz_cmd.c \
	../scamper/host/scamper_host.c \
	../scamper/host/scamper_host_cmd.c
fuzz_cmd_host_LDADD = libcmdtest.la

fuzz_cmd_http_CFLAGS = -DFUZZ_HTTP -I$(top_srcdir)/scamper/http
fuzz_cmd_http_SOURCES = fuzz_cmd.c \
	../scamper/http/scamper_http.c \
	../scamper/http/scamper_http_cmd.c
fuzz_cmd_http_LDADD = libcmdtest.la

fuzz_cmd_owamp_CFLAGS = -DFUZZ_OWAMP -I$(top_srcdir)/scamper/owamp
fuzz_cmd_owamp_SOURCES = fuzz_cmd.c \
	../scamper/owamp/scamper_owamp.c \
	../scamper/owamp/scamper_owamp_cmd.c
fuzz_cmd_owamp_LDADD = libcmdtest.la

fuzz_cmd_ping_CFLAGS = -DFUZZ_PING -I$(top_srcdir)/scamper/ping
fuzz_cmd_ping_SOURCES = fuzz_cmd.c \
	../scamper/ping/scamper_ping.c \
	../scamper/ping/scamper_ping_cmd.c
fuzz_cmd_ping_LDADD = libcmdtest.la

fuzz_cmd_sniff_CFLAGS = -DFUZZ_SNIFF -I$(top_srcdir)/scamper/sniff
fuzz_cmd_sniff_SOURCES = fuzz_cmd.c \
	../scamper/sniff/scamper_sniff.c \
	../scamper/sniff/scamper_sniff_cmd.c
fuzz_cmd_sniff_LDADD = libcmdtest.la

fuzz_cmd_sting_CFLAGS = -DFUZZ_STING -I$(top_srcdir)/scamper/sting
fuzz_cmd_sting_SOURCES = fuzz_cmd.c \
	../scamper/sting/scamper_sting.c \
	../scamper/sting/scamper_sting_cmd.c
fuzz_cmd_sting_LDADD = libcmdtest.la

fuzz_cmd_tbit_CFLAGS = -DFUZZ_TBIT -I$(top_srcdir)/scamper/tbit
fuzz_cmd_tbit_SOURCES = fuzz_cmd.c \
	../scamper/tbit/scamper_tbit.c \
	../scamper/tbit/scamper_tbit_cmd.c
fuzz_cmd_tbit_LDADD = libcmdtest.la

fuzz_cmd_trace_CFLAGS = -DFUZZ_TRACE -I$(top_srcdir)/scamper/trace
fuzz_cmd_trace_SOURCES = fuzz_cmd.c \
	../scamper/trace/scamper_trace.c \
	../scamper/trace/scamper_trace_cmd.c
fuzz_cmd_trace_LDADD = libcmdtest.la

fuzz_cmd_tracelb_CFLAGS = -DFUZZ_TRACELB -I$(top_srcdir)/scamper/tracelb
fuzz_cmd_tracelb_SOURCES = fuzz_cmd.c \
	../scamper/tracelb/scamper_tracelb.c \
	../scamper/tracelb/scamper_tracelb_cmd.c
fuzz_cmd_tracelb_LDADD = libcmdtest.la

fuzz_cmd_udpprobe_CFLAGS = -DFUZZ_UDPPROBE -I$(top_srcdir)/scamper/udpprobe
fuzz_cmd_udpprobe_SOURCES = fuzz_cmd.c \
	../scamper/udpprobe/scamper_udpprobe.c \
	../scamper/udpprobe/scamper_udpprobe_cmd.c
fuzz_cmd_udpprobe_LDADD = libcmdtest.la

unit_cmd_dealias_CFLAGS = -I$(top_srcdir)/scamper/dealias
unit_cmd_dealias_SOURCES = unit_cmd_dealias.c \
	../scamper/dealias/scamper_dealias.c \
	../scamper/dealias/scamper_dealias_lib.c \
	../scamper/dealias/scamper_dealias_cmd.c
unit_cmd_dealias_LDADD = libcmdtest.la

unit_cmd_http_CFLAGS = -I$(top_srcdir)/scamper/http
unit_cmd_http_SOURCES = unit_cmd_http.c \
	../scamper/http/scamper_http.c \
	../scamper/http/scamper_http_lib.c \
	../scamper/http/scamper_http_cmd.c
unit_cmd_http_LDADD = libcmdtest.la

unit_cmd_host_CFLAGS = -I$(top_srcdir)/scamper/host
unit_cmd_host_SOURCES = unit_cmd_host.c \
	../scamper/host/scamper_host.c \
	../scamper/host/scamper_host_lib.c \
	../scamper/host/scamper_host_cmd.c
unit_cmd_host_LDADD = libcmdtest.la

unit_cmd_owamp_CFLAGS = -I$(top_srcdir)/scamper/owamp
unit_cmd_owamp_SOURCES = unit_cmd_owamp.c \
	../scamper/owamp/scamper_owamp.c \
	../scamper/owamp/scamper_owamp_lib.c \
	../scamper/owamp/scamper_owamp_cmd.c
unit_cmd_owamp_LDADD = libcmdtest.la

unit_cmd_ping_CFLAGS = -I$(top_srcdir)/scamper/ping
unit_cmd_ping_SOURCES = unit_cmd_ping.c \
	../scamper/ping/scamper_ping.c \
	../scamper/ping/scamper_ping_lib.c \
	../scamper/ping/scamper_ping_cmd.c
unit_cmd_ping_LDADD = libcmdtest.la

unit_cmd_sniff_CFLAGS = -I$(top_srcdir)/scamper/sniff
unit_cmd_sniff_SOURCES = unit_cmd_sniff.c \
	../scamper/sniff/scamper_sniff.c \
	../scamper/sniff/scamper_sniff_lib.c \
	../scamper/sniff/scamper_sniff_cmd.c
unit_cmd_sniff_LDADD = libcmdtest.la

unit_cmd_sting_CFLAGS = -I$(top_srcdir)/scamper/sting
unit_cmd_sting_SOURCES = unit_cmd_sting.c \
	../scamper/sting/scamper_sting.c \
	../scamper/sting/scamper_sting_lib.c \
	../scamper/sting/scamper_sting_cmd.c
unit_cmd_sting_LDADD = libcmdtest.la

unit_cmd_tbit_CFLAGS = -I$(top_srcdir)/scamper/tbit
unit_cmd_tbit_SOURCES = unit_cmd_tbit.c \
	../scamper/tbit/scamper_tbit.c \
	../scamper/tbit/scamper_tbit_lib.c \
	../scamper/tbit/scamper_tbit_cmd.c
unit_cmd_tbit_LDADD = libcmdtest.la

unit_cmd_trace_CFLAGS = -I$(top_srcdir)/scamper/trace
unit_cmd_trace_SOURCES = unit_cmd_trace.c \
	../scamper/trace/scamper_trace.c \
	../scamper/trace/scamper_trace_lib.c \
	../scamper/trace/scamper_trace_cmd.c
unit_cmd_trace_LDADD = libcmdtest.la

unit_cmd_tracelb_CFLAGS = -I$(top_srcdir)/scamper/tracelb
unit_cmd_tracelb_SOURCES = unit_cmd_tracelb.c \
	../scamper/tracelb/scamper_tracelb.c \
	../scamper/tracelb/scamper_tracelb_lib.c \
	../scamper/tracelb/scamper_tracelb_cmd.c
unit_cmd_tracelb_LDADD = libcmdtest.la

unit_cmd_udpprobe_CFLAGS = -I$(top_srcdir)/scamper/udpprobe
unit_cmd_udpprobe_SOURCES = unit_cmd_udpprobe.c \
	../scamper/udpprobe/scamper_udpprobe.c \
	../scamper/udpprobe/scamper_udpprobe_lib.c \
	../scamper/udpprobe/scamper_udpprobe_cmd.c
unit_cmd_udpprobe_LDADD = libcmdtest.la

unit_addr_CFLAGS = -DBUILD_ADDRCACHE
unit_addr_SOURCES = unit_addr.c \
	../scamper/scamper_addr.c \
	../utils.c \
	../mjl_splaytree.c

unit_base64_CFLAGS = $(AM_CFLAGS)
unit_base64_SOURCES = unit_base64.c \
	../utils.c \
	common.c

fuzz_osinfo_CFLAGS = $(AM_CFLAGS)
fuzz_osinfo_SOURCES = fuzz_osinfo.c
fuzz_osinfo_LDADD = libosinfotest.la

unit_osinfo_CFLAGS = $(AM_CFLAGS)
unit_osinfo_SOURCES = unit_osinfo.c
unit_osinfo_LDADD = libosinfotest.la

unit_dl_filter_compile_CFLAGS = -DTEST_DL_FILTER_COMPILE
unit_dl_filter_compile_SOURCES = unit_dl_filter_compile.c \
	../scamper/scamper_dl.c \
	../utils.c \
	common.c

fuzz_dl_parse_arp_CFLAGS = -DTEST_DL_PARSE_ARP
fuzz_dl_parse_arp_SOURCES = fuzz_dl_parse.c \
	../scamper/scamper_dl.c \
	../utils.c \
	common.c

unit_dl_parse_arp_CFLAGS = -DTEST_DL_PARSE_ARP
unit_dl_parse_arp_SOURCES = unit_dl_parse_arp.c \
	../scamper/scamper_dl.c \
	../scamper/scamper_addr.c \
	../utils.c \
	common.c

fuzz_dl_parse_ip_CFLAGS = -DTEST_DL_PARSE_IP
fuzz_dl_parse_ip_SOURCES = fuzz_dl_parse.c \
	../scamper/scamper_dl.c \
	../utils.c \
	common.c

unit_dl_parse_ip_CFLAGS = -DTEST_DL_PARSE_IP
unit_dl_parse_ip_SOURCES = unit_dl_parse_ip.c \
	../scamper/scamper_dl.c \
	../scamper/scamper_addr.c \
	../utils.c \
	common.c

fuzz_http_lib_chunked_CFLAGS = -I$(top_srcdir)/scamper/http -DFUZZ_CHUNKED
fuzz_http_lib_chunked_SOURCES = fuzz_http_lib.c \
	../scamper/http/scamper_http.c \
	../scamper/http/scamper_http_lib.c
fuzz_http_lib_chunked_LDADD = libcmdtest.la

fuzz_http_lib_hdrs_CFLAGS = -I$(top_srcdir)/scamper/http -DFUZZ_HDRS
fuzz_http_lib_hdrs_SOURCES = fuzz_http_lib.c \
	../scamper/http/scamper_http.c \
	../scamper/http/scamper_http_lib.c
fuzz_http_lib_hdrs_LDADD = libcmdtest.la

unit_http_lib_CFLAGS = -I$(top_srcdir)/scamper/http
unit_http_lib_SOURCES = unit_http_lib.c \
	../scamper/http/scamper_http.c \
	../scamper/http/scamper_http_lib.c
unit_http_lib_LDADD = libcmdtest.la

fuzz_host_rr_list_CFLAGS = -I$(top_srcdir)/scamper/host -DTEST_HOST_RR_LIST
fuzz_host_rr_list_SOURCES = fuzz_host_rr_list.c \
	../scamper/host/scamper_host_do.c \
	../scamper/host/scamper_host.c \
	../scamper/scamper_addr.c \
	../scamper/scamper_list.c \
	../mjl_list.c \
	../utils.c \
	common.c

unit_host_rr_list_CFLAGS = -I$(top_srcdir)/scamper/host \
	-DTEST_HOST_RR_LIST -DCOMMON_CHECK_ADDR
unit_host_rr_list_SOURCES = unit_host_rr_list.c \
	../scamper/host/scamper_host_do.c \
	../scamper/host/scamper_host_lib.c \
	../scamper/host/scamper_host.c \
	../scamper/scamper_addr.c \
	../scamper/scamper_list.c \
	../mjl_list.c \
	../utils.c \
	common.c

fuzz_icmp4_parse_CFLAGS = -DTEST_ICMP4_PARSE
fuzz_icmp4_parse_SOURCES = fuzz_icmp_parse.c \
	../scamper/scamper_icmp4.c \
	../scamper/scamper_icmp_resp.c \
	../utils.c \
	common.c

fuzz_icmp6_parse_CFLAGS = -DTEST_ICMP6_PARSE
fuzz_icmp6_parse_SOURCES = fuzz_icmp_parse.c \
	../scamper/scamper_icmp6.c \
	../scamper/scamper_icmp_resp.c \
	../utils.c \
	common.c

fuzz_icmpext_parse_CFLAGS = $(AM_CFLAGS)
fuzz_icmpext_parse_SOURCES = fuzz_icmpext_parse.c \
	../scamper/scamper_icmpext.c \
	../scamper/scamper_icmpext_int.c \
	../mjl_list.c \
	../utils.c

unit_icmpext_CFLAGS = $(AM_CFLAGS)
unit_icmpext_SOURCES = unit_icmpext.c \
	../scamper/scamper_icmpext.c \
	../scamper/scamper_icmpext_int.c \
	../scamper/scamper_icmpext_lib.c \
	../mjl_list.c \
	../utils.c \
	common.c

unit_libscamperctrl_CFLAGS = \
	-DTEST_LIBSCAMPERCTRL \
	-I$(top_srcdir)/lib/libscamperctrl
unit_libscamperctrl_SOURCES = \
	unit_libscamperctrl.c \
	../utils.c
unit_libscamperctrl_LDADD = libscamperctrltest.la

unit_json_CFLAGS = \
	-I$(top_srcdir)/scamper/dealias \
	-I$(top_srcdir)/scamper/host \
	-I$(top_srcdir)/scamper/neighbourdisc \
	-I$(top_srcdir)/scamper/owamp \
	-I$(top_srcdir)/scamper/ping \
	-I$(top_srcdir)/scamper/trace \
	-I$(top_srcdir)/scamper/udpprobe
unit_json_SOURCES = unit_json.c \
	../utils.c \
	common_ok.c \
	common_dealias.c \
	common_host.c \
	common_neighbourdisc.c \
	common_owamp.c \
	common_ping.c \
	common_trace.c \
	common_udpprobe.c
unit_json_LDADD = libscamperfiletest.la

fuzz_warts_CFLAGS = $(AM_CFLAGS)
fuzz_warts_SOURCES = fuzz_warts.c
fuzz_warts_LDADD = libscamperfiletest.la

fuzz_warts2json_CFLAGS = $(AM_CFLAGS)
fuzz_warts2json_SOURCES = fuzz_warts2json.c
fuzz_warts2json_LDADD = libscamperfiletest.la

fuzz_warts2text_CFLAGS = $(AM_CFLAGS)
fuzz_warts2text_SOURCES = fuzz_warts2text.c
fuzz_warts2text_LDADD = libscamperfiletest.la

unit_warts_CFLAGS = \
	-I$(top_srcdir)/scamper/dealias \
	-I$(top_srcdir)/scamper/host \
	-I$(top_srcdir)/scamper/http \
	-I$(top_srcdir)/scamper/neighbourdisc \
	-I$(top_srcdir)/scamper/owamp \
	-I$(top_srcdir)/scamper/ping \
	-I$(top_srcdir)/scamper/trace \
	-I$(top_srcdir)/scamper/udpprobe
unit_warts_SOURCES = unit_warts.c \
	../utils.c \
	common_ok.c \
	common_dealias.c \
	common_host.c \
	common_http.c \
	common_neighbourdisc.c \
	common_owamp.c \
	common_ping.c \
	common_trace.c \
	common_udpprobe.c
unit_warts_LDADD = libscamperfiletest.la

unit_options_CFLAGS = $(AM_CFLAGS)
unit_options_SOURCES = unit_options.c \
	../scamper/scamper_options.c \
	../utils.c

unit_ping_dup_CFLAGS = -I$(top_srcdir)/scamper/ping
unit_ping_dup_SOURCES = unit_ping_dup.c \
	../utils.c \
	common_ok.c \
	common_ping.c
unit_ping_dup_LDADD = libscamperfiletest.la

unit_ping_lib_CFLAGS = -I$(top_srcdir)/scamper/ping
unit_ping_lib_SOURCES = unit_ping_lib.c \
	../scamper/ping/scamper_ping.c \
	../scamper/ping/scamper_ping_lib.c
unit_ping_lib_LDADD = libcmdtest.la

unit_trace_dup_CFLAGS = -I$(top_srcdir)/scamper/trace
unit_trace_dup_SOURCES = unit_trace_dup.c \
	../utils.c \
	common_ok.c \
	common_trace.c
unit_trace_dup_LDADD = libscamperfiletest.la

unit_huffman_CFLAGS = $(AM_CFLAGS)
unit_huffman_SOURCES = unit_huffman.c \
	../mjl_huffman.c \
	../utils.c \
	common.c

unit_heap_CFLAGS = $(AM_CFLAGS) -DMJLHEAP_DEBUG
unit_heap_SOURCES = unit_heap.c \
	../mjl_heap.c

unit_prefixtree_CFLAGS = $(AM_CFLAGS) -DTEST_PREFIXTREE
unit_prefixtree_SOURCES = unit_prefixtree.c \
	../mjl_prefixtree.c \
	../utils.c

unit_probe_build_CFLAGS = -DTEST_PROBE_BUILD
unit_probe_build_SOURCES = unit_probe_build.c \
	../scamper/scamper_addr.c \
	../scamper/scamper_ip4.c \
	../scamper/scamper_ip6.c \
	../scamper/scamper_icmp4.c \
	../scamper/scamper_icmp6.c \
	../scamper/scamper_tcp4.c \
	../scamper/scamper_tcp6.c \
	../scamper/scamper_udp4.c \
	../scamper/scamper_udp6.c \
	../utils.c \
	common.c

fuzz_rxifd_h3_request_CFLAGS = \
	-DTEST_RXIFD_H3_REQUEST -I$(top_srcdir)/utils/sc_rxifd
fuzz_rxifd_h3_request_SOURCES = fuzz_rxifd_h3_request.c \
	../utils/sc_rxifd/sc_rxifd.c \
	../mjl_huffman.c \
	../utils.c

unit_rxifd_h3_request_CFLAGS = \
	-DTEST_RXIFD_H3_REQUEST -I$(top_srcdir)/utils/sc_rxifd
unit_rxifd_h3_request_SOURCES = unit_rxifd_h3_request.c \
	../utils/sc_rxifd/sc_rxifd.c \
	../mjl_huffman.c \
	../utils.c \
	common.c

unit_splaytree_CFLAGS = $(AM_CFLAGS) \
	-DMJLSPLAYTREE_DEBUG -DSPLAYTREE_STACK_NODEC=2
unit_splaytree_SOURCES = unit_splaytree.c \
	../mjl_splaytree.c

unit_string_CFLAGS = $(AM_CFLAGS)
unit_string_SOURCES = unit_string.c \
	../utils.c

unit_text_CFLAGS = \
	-I$(top_srcdir)/scamper/dealias \
	-I$(top_srcdir)/scamper/ping \
	-I$(top_srcdir)/scamper/trace
unit_text_SOURCES = unit_text.c \
	../utils.c \
	common_ok.c \
	common_dealias.c \
	common_ping.c \
	common_trace.c
unit_text_LDADD = libscamperfiletest.la

unit_timeval_CFLAGS = $(AM_CFLAGS)
unit_timeval_SOURCES = unit_timeval.c \
	../utils.c

unit_fds_CFLAGS = -DTEST_FDS
unit_fds_SOURCES = unit_fds.c \
	../scamper/scamper_fds.c \
	../scamper/scamper_addr.c \
	../scamper/scamper_dl.c \
	../utils.c \
	../mjl_list.c \
	../mjl_splaytree.c \
	common.c

CLEANFILES = *~ *.core config-*.txt \
	dealias-*.warts \
	host-*.warts \
	http-*.warts \
	neighbourdisc-*.warts \
	ping-*warts \
	trace-*.warts \
	udpprobe-*.warts \
	h3-frame-*.dat
