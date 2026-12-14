# Process this file with autoconf to produce a configure script.

AC_INIT([scamper],[20261214],[mjl@luckie.org.nz])

AC_CONFIG_SRCDIR([scamper/scamper.c])
AC_CONFIG_AUX_DIR([.])
AC_CONFIG_HEADERS([config.h])
AC_CONFIG_MACRO_DIR([m4])
AC_CANONICAL_HOST
AM_INIT_AUTOMAKE([foreign])
AM_MAINTAINER_MODE([disable])

LT_INIT
AC_PROG_CC
AC_PROG_INSTALL
AC_PROG_MKDIR_P
AC_LANG(C)

# Whether all the debugging output should be spewed out
AC_ARG_ENABLE([debug],
  [AS_HELP_STRING([--enable-debug], [build with debug output and asserts])])
if test "x$enable_debug" != "xyes"; then
  AC_DEFINE([NDEBUG],[1],[Define to 1 if we don't want to do any debugging])
fi

# Debug file support
AC_ARG_ENABLE([debug-file],
  [AS_HELP_STRING([--disable-debug-file],
		  [remove support for generating a debug file])])
if test "x$enable_debug_file" = "xno"; then
  AC_DEFINE([WITHOUT_DEBUGFILE], [1],
            [Defined to 1 if we don't want to be able generate a debugfile])
fi

# --disable-scamper-privsep
AC_ARG_ENABLE([scamper-privsep],
  [AS_HELP_STRING([--disable-scamper-privsep],
                  [build scamper without support for privilege separation])],
  [enable_scamper_privsep=$enableval],
  [enable_scamper_privsep=yes])
if test "x$enable_scamper_privsep" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_PRIVSEP], [1],
            [Define to 1 to not build scamper with privilege separation])
elif test "x$enable_scamper_privsep" = "xrootonly"; then
  AC_DEFINE([ENABLE_SCAMPER_PRIVSEP_ROOTONLY], [1],
            [Define to 1 to build scamper with privilege separation for root only])
elif test "x$enable_scamper_privsep" != "xyes"; then
  AC_MSG_ERROR([invalid value $enable_scamper_privsep for --enable-scamper-privsep])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_PRIVSEP],
  [test "x$enable_scamper_privsep" != "xno"])

# --disable-scamper-dnp
AC_ARG_ENABLE([scamper-dnp],
  [AS_HELP_STRING([--disable-scamper-dnp],
                  [build scamper without support for do-not-probe list])],
  [enable_scamper_dnp=$enableval],
  [enable_scamper_dnp=yes])
if test "x$enable_scamper_dnp" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_DNP], [1],
            [Define to 1 to not build scamper with support for do-not-probe])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_DNP], [test "x$enable_scamper_dnp" != "xno"])

# --with-privsep-user --with-privsep-dir
# --with-privsep-dirowner --with-privsep-dirgroup
AC_ARG_WITH([privsep_user],
  [AS_HELP_STRING([--with-privsep-user=USER],
                  [sets user name for privsep process])],
  [privsep_user=$withval],
  [privsep_user=nobody])
AC_ARG_WITH([privsep_dir],
  [AS_HELP_STRING([--with-privsep-dir=DIR],
                  [sets chroot directory for privsep process])],
  [privsep_dir=$withval],
  [privsep_dir=/var/empty])
AC_ARG_WITH([privsep_dir_owner],
  [AS_HELP_STRING([--with-privsep-dir-owner=USER],
                  [sets chroot directory owner])],
  [privsep_dir_owner=$withval],
  [privsep_dir_owner=root])
AC_ARG_WITH([privsep_dir_group],
  [AS_HELP_STRING([--with-privsep-dir-group=GROUP],
                  [sets chroot directory group id])],
  [privsep_dir_group=$withval],
  [privsep_dir_group=wheel])
AC_SUBST(privsep_user)
AC_SUBST(privsep_dir)
AC_SUBST(privsep_dir_owner)
AC_SUBST(privsep_dir_group)
AC_DEFINE_UNQUOTED(PRIVSEP_USER,
  ["$privsep_user"],
  [user name for privsep process])
AC_DEFINE_UNQUOTED(PRIVSEP_DIR,
  ["$privsep_dir"],
  [chroot directory for privsep process])
AC_DEFINE_UNQUOTED(PRIVSEP_DIR_OWNER,
  ["$privsep_dir_owner"],
  [chroot directory owner])
AC_DEFINE_UNQUOTED(PRIVSEP_DIR_GROUP,
  ["$privsep_dir_group"],
  [chroot directory group id])

# --disable-scamper-trace
AC_ARG_ENABLE([scamper_trace],
  [AS_HELP_STRING([--disable-scamper-trace],
		  [disable trace method in scamper])],
  [enable_scamper_trace=$enableval],
  [enable_scamper_trace=yes]
)
if test "x$enable_scamper_trace" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_TRACE], [1],
  	    [Define to 1 to disable trace method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_TRACE],
  [test "x$enable_scamper_trace" = "xyes"])

# --disable-scamper-ping
AC_ARG_ENABLE([scamper_ping],
  [AS_HELP_STRING([--disable-scamper-ping],
                  [disable ping method in scamper])],
  [enable_scamper_ping=$enableval],
  [enable_scamper_ping=yes]
)
if test "x$enable_scamper_ping" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_PING], [1],
  	    [Define to 1 to disable ping method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_PING],
  [test "x$enable_scamper_ping" = "xyes"])

# --disable-scamper-tracelb
AC_ARG_ENABLE([scamper_tracelb],
  [AS_HELP_STRING([--disable-scamper-tracelb],
		  [disable tracelb method in scamper])],
  [enable_scamper_tracelb=$enableval],
  [enable_scamper_tracelb=yes]
)
if test "x$enable_scamper_tracelb" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_TRACELB], [1],
  	    [Define to 1 to disable tracelb method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_TRACELB],
  [test "x$enable_scamper_tracelb" = "xyes"])

# --disable-scamper-dealias
AC_ARG_ENABLE([scamper_dealias],
  [AS_HELP_STRING([--disable-scamper-dealias],
		  [disable dealias method in scamper])],
  [enable_scamper_dealias=$enableval],
  [enable_scamper_dealias=yes]
)
if test "x$enable_scamper_dealias" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_DEALIAS], [1],
  	    [Define to 1 to disable dealias method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_DEALIAS],
  [test "x$enable_scamper_dealias" = "xyes"])

# --disable-scamper-tbit
AC_ARG_ENABLE([scamper_tbit],
  [AS_HELP_STRING([--disable-scamper-tbit],
                  [disable tbit method in scamper])],
  [enable_scamper_tbit=$enableval],
  [enable_scamper_tbit=yes]
)
if test "x$enable_scamper_tbit" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_TBIT], [1],
  	    [Define to 1 to disable tbit method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_TBIT],
  [test "x$enable_scamper_tbit" = "xyes"])

# --disable-scamper-sting
AC_ARG_ENABLE([scamper_sting],
  [AS_HELP_STRING([--disable-scamper-sting],
		  [disable sting method in scamper])],
  [enable_scamper_sting=$enableval],
  [enable_scamper_sting=yes]
)
if test "x$enable_scamper_sting" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_STING], [1],
  	    [Define to 1 to disable sting method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_STING],
  [test "x$enable_scamper_sting" = "xyes"])

# --disable-scamper-sniff
AC_ARG_ENABLE([scamper_sniff],
  [AS_HELP_STRING([--disable-scamper-sniff],
		  [disable sniff method in scamper])],
  [enable_scamper_sniff=$enableval],
  [enable_scamper_sniff=yes]
)
if test "x$enable_scamper_sniff" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_SNIFF], [1],
  	    [Define to 1 to disable sniff method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_SNIFF],
  [test "x$enable_scamper_sniff" = "xyes"])

# --disable-scamper-host
AC_ARG_ENABLE([scamper_host],
  [AS_HELP_STRING([--disable-scamper-host],
		  [disable host method in scamper])],
  [enable_scamper_host=$enableval],
  [enable_scamper_host=yes]
)
if test "x$enable_scamper_host" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_HOST], [1],
            [Define to 1 to disable host method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_HOST],
  [test "x$enable_scamper_host" = "xyes"])

# --disable-scamper-http
AC_ARG_ENABLE([scamper_http],
  [AS_HELP_STRING([--disable-scamper-http],
		  [disable http method in scamper])],
  [enable_scamper_http=$enableval],
  [enable_scamper_http=yes]
)
if test "x$enable_scamper_http" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_HTTP], [1],
            [Define to 1 to disable http method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_HTTP],
  [test "x$enable_scamper_http" = "xyes"])

# --disable-scamper-udpprobe
AC_ARG_ENABLE([scamper_udpprobe],
  [AS_HELP_STRING([--disable-scamper-udpprobe],
		  [disable udpprobe method in scamper])],
  [enable_scamper_udpprobe=$enableval],
  [enable_scamper_udpprobe=yes]
)
if test "x$enable_scamper_udpprobe" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_UDPPROBE], [1],
            [Define to 1 to disable udpprobe method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_UDPPROBE],
  [test "x$enable_scamper_udpprobe" = "xyes"])

# --disable-scamper-owamp
AC_ARG_ENABLE([scamper_owamp],
  [AS_HELP_STRING([--disable-scamper-owamp],
		  [disable owamp method in scamper])],
  [enable_scamper_owamp=$enableval],
  [enable_scamper_owamp=yes]
)
if test "x$enable_scamper_owamp" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_OWAMP], [1],
            [Define to 1 to disable owamp method in scamper])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_OWAMP],
  [test "x$enable_scamper_owamp" = "xyes"])

# dmalloc support
AC_ARG_WITH([dmalloc],
  [AS_HELP_STRING([--with-dmalloc], [enable support for dmalloc])])
if test "x$with_dmalloc" = "xyes"; then
	AC_CHECK_LIB([dmalloc],	[dmalloc_malloc],
		[
		CPPFLAGS="$CPPFLAGS -DDMALLOC"
		LIBS="$LIBS -ldmalloc"
		],
		[AC_MSG_FAILURE([dmalloc test failed (remove --with-dmalloc)])])
fi

# pcre / pcre2 support
AC_ARG_WITH([pcre],
  [AS_HELP_STRING([--with-pcre], [use pcre for regex engine])])
AC_ARG_WITH([pcre2],
  [AS_HELP_STRING([--with-pcre2], [use pcre2 for regex engine])])
if test "x$with_pcre" = "xyes" && test "x$with_pcre2" = "xyes"; then
  AC_MSG_ERROR([--with-pcre and --with-pcre2 are mutually exclusive])
fi
if test "x$with_pcre" = "xyes"; then
	AC_CHECK_LIB([pcre], [pcre_compile],
		[
		PCRE_CFLAGS="-DHAVE_PCRE"
		PCRE_LIBS="-lpcre"
		],
		[AC_MSG_FAILURE([pcre test failed (remove --with-pcre)])])
fi
if test "x$with_pcre2" = "xyes"; then
	AC_CHECK_LIB([pcre2-8], [pcre2_compile_8],
		[
		PCRE_CFLAGS="-DHAVE_PCRE2"
		PCRE_LIBS="-lpcre2-8"
		],
		[AC_MSG_FAILURE([pcre2 test failed (remove --with-pcre2)])])
fi

AC_SUBST(PCRE_CFLAGS)
AC_SUBST(PCRE_LIBS)

# build libraries
AC_ARG_ENABLE([libs],
  [AS_HELP_STRING([--disable-libs], [do not build scamper libraries])],
  [enable_libs=$enableval],
  [enable_libs=yes]
)
AM_CONDITIONAL([ENABLE_LIBS], [test "x$enable_libs" = "xyes"])

# python bindings
AC_ARG_WITH([python],
  [AS_HELP_STRING([--with-python], [build python interface to scamper])])
if test "x$with_python" = "xyes"; then
   AX_PYTHON_DEVEL([>='3.0'])
fi
AM_CONDITIONAL([ENABLE_PYTHON],
	[test "x$enable_libs" = "xyes" && test "x$with_python" = "xyes"])

# build tests
AC_ARG_ENABLE([tests],
  [AS_HELP_STRING([--enable-tests], [build tests])],
  [enable_tests=$enableval],
  [enable_tests=no]
)
AM_CONDITIONAL([ENABLE_TESTS], [test "x$enable_tests" = "xyes"])

# build utils
AC_ARG_ENABLE([utils],
  [AS_HELP_STRING([--disable-utils], [do not build utils])],
  [enable_utils=$enableval],
  [enable_utils=yes]
)
AM_CONDITIONAL([ENABLE_UTILS], [test "x$enable_utils" = "xyes"])

# sc_hoiho utility
AC_ARG_ENABLE([sc_hoiho],
  [AS_HELP_STRING([--enable-sc_hoiho], [enable support for sc_hoiho])],
  [enable_sc_hoiho=$enableval],
  [enable_sc_hoiho=no]
)
AM_CONDITIONAL([ENABLE_SC_HOIHO],
	[test "x$enable_utils" = "xyes" && test "x$enable_sc_hoiho" = "xyes"])

# sc_minrtt utility
AC_ARG_ENABLE([sc_minrtt],
  [AS_HELP_STRING([--enable-sc_minrtt], [enable support for sc_minrtt])],
  [enable_sc_minrtt=$enableval],
  [enable_sc_minrtt=no]
)
AM_CONDITIONAL([ENABLE_SC_MINRTT],
	[test "x$enable_utils" = "xyes" && test "x$enable_sc_minrtt" = "xyes"])

# sc_rxifd utility
AC_ARG_ENABLE([sc_rxifd],
  [AS_HELP_STRING([--enable-sc_rxifd], [enable support for sc_rxifd])],
  [enable_sc_rxifd=$enableval],
  [enable_sc_rxifd=no]
)
AM_CONDITIONAL([ENABLE_SC_RXIFD],
	[test "x$enable_utils" = "xyes" && test "x$enable_sc_rxifd" = "xyes"])

# sc_uptime prober support
AC_ARG_ENABLE([sc_uptime],
  [AS_HELP_STRING([--enable-sc_uptime], [enable support for sc_uptime])],
  [enable_sc_uptime=$enableval],
  [enable_sc_uptime=no]
)
AM_CONDITIONAL([ENABLE_SC_UPTIME],
	[test "x$enable_utils" = "xyes" && test "x$enable_sc_uptime" = "xyes"])

# Checks for header files.
AC_HEADER_SYS_WAIT
AC_CHECK_HEADERS(arpa/inet.h)
AC_CHECK_HEADERS(fcntl.h)
AC_CHECK_HEADERS(limits.h)
AC_CHECK_HEADERS(netdb.h)
AC_CHECK_HEADERS(net/if_dl.h)
AC_CHECK_HEADERS(net/if_types.h)
AC_CHECK_HEADERS(netinet/in.h)
AC_CHECK_HEADERS(netinet/tcp_timer.h)
AC_CHECK_HEADERS(poll.h)
AC_CHECK_HEADERS(stdint.h)
AC_CHECK_HEADERS(stdlib.h)
AC_CHECK_HEADERS(string.h)
AC_CHECK_HEADERS(sys/epoll.h)
AC_CHECK_HEADERS(sys/event.h)
AC_CHECK_HEADERS(sys/ioctl.h)
AC_CHECK_HEADERS(sys/param.h)
AC_CHECK_HEADERS(sys/socket.h)
AC_CHECK_HEADERS(sys/socketvar.h)
AC_CHECK_HEADERS(sys/time.h)
AC_CHECK_HEADERS(unistd.h)
AC_CHECK_HEADERS(ifaddrs.h)
AC_CHECK_HEADERS(linux/if_packet.h)

# sys/sysctl.h requires other headers on at least OpenBSD
AC_CHECK_HEADERS([sys/sysctl.h], [], [],
[[
#if HAVE_SYS_PARAM_H
# include <sys/param.h>
#endif
]])

AC_CHECK_HEADERS([netinet/ip_fw.h netinet6/ip6_fw.h], [], [],
[[
#if HAVE_SYS_TYPES_H
# include <sys/types.h>
#endif
#if HAVE_SYS_SOCKET_H
# include <sys/socket.h>
#endif
#if HAVE_NETINET_IN_H
# include <netinet/in.h>
#endif
#if HAVE_ARPA_INET_H
# include <arpa/inet.h>
#endif
#include <net/if.h>
#include <netinet/ip_compat.h>
]])

AC_CHECK_HEADERS([netinet/tcp_var.h], [], [],
[[
#if HAVE_SYS_TYPES_H
# include <sys/types.h>
#endif
#if HAVE_SYS_SOCKET_H
# include <sys/socket.h>
#endif
#if HAVE_NETINET_IN_H
# include <netinet/in.h>
#endif
#include <sys/queue.h>
#if HAVE_NETINET_TCP_TIMER_H
# include <netinet/tcp_timer.h>
#endif
#include <netinet/tcp.h>
]])

AC_CHECK_HEADERS(net/pfvar.h, [], [],
[[
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>
]])

AC_CHECK_HEADERS(linux/netlink.h, [], [],
[[
#include <sys/types.h>
#include <sys/socket.h>
]])

# Checks for typedefs, structures, and compiler characteristics.
AC_C_CONST
AC_TYPE_UID_T
AC_TYPE_INT16_T
AC_TYPE_INT32_T
AC_TYPE_MODE_T
AC_TYPE_OFF_T
AC_TYPE_PID_T
AC_TYPE_SIZE_T
AC_TYPE_SSIZE_T
AC_STRUCT_TM
AC_TYPE_UINT16_T
AC_TYPE_UINT32_T
AC_TYPE_UINT64_T
AC_TYPE_UINT8_T

# Checks for library functions.
AC_FUNC_CHOWN
AC_FUNC_FORK
AC_CHECK_FUNCS(arc4random)
AC_CHECK_FUNCS(arc4random_buf)
AC_CHECK_FUNCS(arc4random_uniform)
AC_CHECK_FUNCS(atexit)
AC_CHECK_FUNCS(calloc)
AC_CHECK_FUNCS(chroot)
AC_CHECK_FUNCS(daemon)
AC_CHECK_FUNCS(endpwent)
AC_CHECK_FUNCS(epoll_wait)
AC_CHECK_FUNCS(fcntl)
AC_CHECK_FUNCS(fchown)
AC_CHECK_FUNCS(ftruncate)
AC_CHECK_FUNCS(getdtablesize)
AC_CHECK_FUNCS(gethostname)
AC_CHECK_FUNCS(getifaddrs)
AC_CHECK_FUNCS(getpagesize)
AC_CHECK_FUNCS(gettimeofday)
AC_CHECK_FUNCS(isatty)
AC_CHECK_FUNCS(kqueue)
AC_CHECK_FUNCS(memmove)
AC_CHECK_FUNCS(memset)
AC_CHECK_FUNCS(mkdir)
AC_CHECK_FUNCS(pledge)
AC_CHECK_FUNCS(poll)
AC_CHECK_FUNCS(rmdir)
AC_CHECK_FUNCS(select)
AC_CHECK_FUNCS(seteuid)
AC_CHECK_FUNCS(setproctitle)
AC_CHECK_FUNCS(signal)
AC_CHECK_FUNCS(sigaction)
AC_CHECK_FUNCS(socket)
AC_CHECK_FUNCS(snprintf)
AC_CHECK_FUNCS(strcasecmp)
AC_CHECK_FUNCS(strcasestr)
AC_CHECK_FUNCS(strdup)
AC_CHECK_FUNCS(strerror)
AC_CHECK_FUNCS(strncasecmp)
AC_CHECK_FUNCS(strtol)
AC_CHECK_FUNCS(sysctl)
AC_CHECK_FUNCS(uname)
AC_CHECK_FUNCS(unveil)

AC_CHECK_SIZEOF(long)

AC_CHECK_DECLS([getpagesize])

# select() on windows requires linking against the winsock library,
# which AC_CHECK_FUNCS does not do
if test "x$ac_cv_func_select" != "xyes"; then
   save_LIBS="$LIBS"
   LIBS="$LIBS -lws2_32"
   AC_MSG_CHECKING([for select in -lws2_32])
   AC_LINK_IFELSE([
     AC_LANG_PROGRAM([
	[#include <winsock2.h>]],
	[
	 [fd_set fds;]
	 [struct timeval tv;]
	 [FD_ZERO(&fds);]
	 [tv.tv_sec = 0; tv.tv_usec = 0;]
	 [select(0, &fds, 0, 0, &tv);]
	])
   ],
   [
	AC_MSG_RESULT([yes])
	AC_DEFINE([HAVE_SELECT], [1],
		[Define to 1 if you have the `select' function.])
	have_winsock_select=yes
   ],
   [
	AC_MSG_RESULT([no])
	have_winsock_select=no
   ])
   LIBS="$save_LIBS"
else
   have_winsock_select=no
fi

# --enable-scamper-select
AC_ARG_ENABLE([scamper-select],
  [AS_HELP_STRING([--enable-scamper-select],
                  [build scamper with support for select syscall @<:@default=auto@:>@])],
  [enable_scamper_select=$enableval],
  [enable_scamper_select=auto]
)
# by default, only build with select support if we did not find poll,
# kqueue, or epoll_wait.
if test "x$enable_scamper_select" = "xauto"; then
  if test "x$ac_cv_func_poll" = "xyes" -o \
          "x$ac_cv_func_kqueue" = "xyes" -o \
          "x$ac_cv_func_epoll_wait" = "xyes"; then
    enable_scamper_select=no
  elif test "x$ac_cv_func_select" = "xyes" -o \
            "x$have_winsock_select" = "xyes"; then
    enable_scamper_select=yes
  else
    AC_MSG_ERROR([no poll, kqueue, epoll_wait, or select])
  fi
fi
if test "x$enable_scamper_select" = "xno"; then
  AC_DEFINE([DISABLE_SCAMPER_SELECT],[1],
            [Define to 1 to not build scamper with support for select syscall])
fi

AC_CHECK_MEMBER([struct sockaddr.sa_len],
	[AC_DEFINE([HAVE_STRUCT_SOCKADDR_SA_LEN],[1],
	[Define if struct sockaddr has an sa_len member])],[:],
	[#include <sys/types.h>
	 #include <sys/socket.h>])

if test "x$ac_cv_header_net_pfvar_h" = "xyes"; then
   AC_CHECK_MEMBER([struct pfioc_trans_e.type],
	[AC_DEFINE([HAVE_STRUCT_PFIOC_TRANS_E_TYPE],[1],
	[Define if struct pfioc_trans_e has a type member])],[:],
	[#include <sys/types.h>
	 #include <sys/socket.h>
	 #include <netinet/in.h>
	 #include <net/if.h>
	 #include <net/pfvar.h>])
   AC_CHECK_MEMBER([struct pfioc_trans_e.rs_num],
	[AC_DEFINE([HAVE_STRUCT_PFIOC_TRANS_E_RS_NUM],[1],
	[Define if struct pfioc_trans_e has a rs_num member])],[:],
	[#include <sys/types.h>
	 #include <sys/socket.h>
	 #include <netinet/in.h>
	 #include <net/if.h>
	 #include <net/pfvar.h>])
   AC_CHECK_MEMBER([struct pf_rule.nat],
	[AC_DEFINE([HAVE_STRUCT_PF_RULE_NAT],[1],
	[Define if struct pf_rule has a nat member])],[:],
	[#include <sys/types.h>
	 #include <sys/socket.h>
	 #include <netinet/in.h>
	 #include <net/if.h>
	 #include <net/pfvar.h>])
   AC_CHECK_MEMBER([struct pf_rule.rdr],
	[AC_DEFINE([HAVE_STRUCT_PF_RULE_RDR],[1],
	[Define if struct pf_rule has a rdr member])],[:],
	[#include <sys/types.h>
	 #include <sys/socket.h>
	 #include <netinet/in.h>
	 #include <net/if.h>
	 #include <net/pfvar.h>])
fi

# Check for structs
AC_MSG_CHECKING([for struct nlmsghdr])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM(
	[[
		#include <sys/types.h>
		#include <sys/socket.h>
		#include <linux/netlink.h>
	]],
	[[
		struct nlmsghdr msg;
	]])],
	[
		AC_MSG_RESULT([yes])
		AC_DEFINE([HAVE_STRUCT_NLMSGHDR], [1],
		[Define to 1 if you have the `nlmsghdr' struct.])
	],
	[
		AC_MSG_RESULT([no])
	])

AC_MSG_CHECKING([for struct nlmsgerr])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM(
	[[
		#include <sys/types.h>
		#include <sys/socket.h>
		#include <linux/netlink.h>
	]],
	[[
		struct nlmsgerr msgerr;
	]])],
	[
		AC_MSG_RESULT([yes])
		AC_DEFINE([HAVE_STRUCT_NLMSGERR], [1],
		[Define to 1 if you have the `nlmsgerr' struct.])
	],
	[
		AC_MSG_RESULT([no])
	])

AC_MSG_CHECKING([for struct sockaddr_nl])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM(
	[[
		#include <sys/types.h>
		#include <sys/socket.h>
		#include <linux/netlink.h>
	]],
	[[
		struct sockaddr_nl snl;
	]])],
	[
		AC_MSG_RESULT([yes])
		AC_DEFINE([HAVE_STRUCT_SOCKADDR_NL], [1],
		[Define to 1 if you have the `sockaddr_nl' struct.])
	],
	[
		AC_MSG_RESULT([no])
	])

AC_MSG_CHECKING([for struct tpacket_req3])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM(
	[[
		#include <linux/if_packet.h>
	]],
	[[
		struct tpacket_req3 req3;
	]])],
	[
		AC_MSG_RESULT([yes])
		AC_DEFINE([HAVE_STRUCT_TPACKET_REQ3], [1],
		[Define to 1 if you have the `tpacket_req3' struct.])
	],
	[
		AC_MSG_RESULT([no])
	])

AC_MSG_CHECKING([for clock_gettime(CLOCK_MONOTONIC)])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM(
	[[
		#include <time.h>
	]],
	[[
		struct timespec ts;
		clock_gettime(CLOCK_MONOTONIC, &ts);
	]])],
	[
		AC_MSG_RESULT([yes])
		AC_DEFINE([HAVE_CLOCK_MONOTONIC], [1],
		[Define to 1 if you have `CLOCK_MONOTONIC'.])
	],
	[
		AC_MSG_RESULT([no])
	])

AC_ARG_ENABLE([scamper-ring],
  [AS_HELP_STRING([--enable-scamper-ring], [enable ring buffer by default])],
  [enable_scamper_ring=$enableval],
  [enable_scamper_ring=no])
if test "x$enable_scamper_ring" = "xyes"; then
  AC_DEFINE([ENABLE_SCAMPER_RING], [1],
            [Define to 1 if we want to use ring buffer by default])
fi
AM_CONDITIONAL([ENABLE_SCAMPER_RING], [test "x$enable_scamper_ring" = "xyes"])

# These libraries have to be explicitly linked in OpenSolaris
AC_SEARCH_LIBS(getaddrinfo, socket, [], [], -lnsl)
AC_SEARCH_LIBS(inet_ntop, nsl, [], [], -lsocket)

# Some systems need -lm to use sqrt.
AC_SEARCH_LIBS(sqrt, m, [], [], [])

AX_CHECK_OPENSSL(
	[AC_DEFINE([HAVE_OPENSSL], [1], [Define to 1 if you have OpenSSL])]
	[CFLAGS="$CFLAGS $OPENSSL_INCLUDES"]
	[have_openssl=yes])
AM_CONDITIONAL([HAVE_OPENSSL], [test "x$have_openssl" = "xyes"])

if test "x$have_openssl" = "xyes"; then
   save_LIBS="$LIBS"
   save_LDFLAGS="$LDFLAGS"
   LDFLAGS="$LDFLAGS $OPENSSL_LDFLAGS"
   LIBS="$LIBS $OPENSSL_LIBS"
   AC_MSG_CHECKING([for X509_VERIFY_PARAM_set1_host])
   AC_LINK_IFELSE([
     AC_LANG_PROGRAM([
	[#include <openssl/bio.h>]
	[#include <openssl/ssl.h>]
	[#include <openssl/err.h>]
	[#include <openssl/x509v3.h>]],
	[
	 [X509_VERIFY_PARAM *p = X509_VERIFY_PARAM_new();]
	 [X509_VERIFY_PARAM_set_hostflags(p, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);]
	 [X509_VERIFY_PARAM_set1_host(p, "localhost", 0);]
	])
   ],
   [
	AC_MSG_RESULT([yes])
	AC_DEFINE([HAVE_X509_VERIFY_PARAM_SET1_HOST], [1],
		[Define to 1 if you have the `X509_VERIFY_PARAM_set1_host' function])
   ],
   [
	AC_MSG_RESULT([no])
   ])
   AC_MSG_CHECKING([for ASN1_STRING_get0_data])
   AC_LINK_IFELSE([
     AC_LANG_PROGRAM([
	[#include <openssl/bio.h>]
	[#include <openssl/ssl.h>]
	[#include <openssl/err.h>]
	[#include <openssl/x509v3.h>]],
	[
	 [ASN1_STRING_get0_data(NULL);]
	])
   ],
   [
	AC_MSG_RESULT([yes])
	AC_DEFINE([HAVE_ASN1_STRING_GET0_DATA], [1],
		[Define to 1 if you have the `ASN1_STRING_get0_data' function])
   ],
   [
	AC_MSG_RESULT([no])
   ])
   AC_MSG_CHECKING([for SSL_set1_ech_config_list])
   AC_LINK_IFELSE([
     AC_LANG_PROGRAM([
	[#include <openssl/bio.h>]
	[#include <openssl/ssl.h>]
	[#include <openssl/err.h>]],
	[
	 [SSL_set1_ech_config_list(NULL, NULL, 0);]
	])
   ],
   [
	AC_MSG_RESULT([yes])
	AC_DEFINE([HAVE_SSL_SET1_ECH_CONFIG_LIST], [1],
		[Define to 1 if you have the `SSL_set1_ech_config_list' function])
   ],
   [
	AC_MSG_RESULT([no])
   ])
   AC_MSG_CHECKING([for OSSL_QUIC_server_method])
   AC_LINK_IFELSE([
     AC_LANG_PROGRAM([
	[#include <openssl/bio.h>]
	[#include <openssl/ssl.h>]
	[#include <openssl/err.h>]],
	[
	 [SSL_CTX_new(OSSL_QUIC_server_method());]
	])
   ],
   [
	AC_MSG_RESULT([yes])
	AC_DEFINE([HAVE_OSSL_QUIC_SERVER_METHOD], [1],
		[Define to 1 if you have the `OSSL_QUIC_server_method' function])
	have_ossl_quic_server_method=yes
   ],
   [
	AC_MSG_RESULT([no])
   ])
   LDFLAGS="$save_LDFLAGS"
   LIBS="$save_LIBS"
fi

AM_CONDITIONAL([HAVE_OSSL_QUIC_SERVER_METHOD],
	[test "x$have_ossl_quic_server_method" = "xyes"])

# zlib support
AC_ARG_WITH([zlib],
  [AS_HELP_STRING([--with-zlib],
		  [support gz streams @<:@default=check@:>@])],
  [],
  [with_zlib=check])
AS_IF([test "x$with_zlib" != "xno"],[
  save_LIBS="$LIBS"
  LIBS="$LIBS -lz"
  AC_MSG_CHECKING([for inflateInit2 in -lz])
  AC_LINK_IFELSE([AC_LANG_PROGRAM(
    [[
      #ifdef HAVE_STRING_H
      #include <string.h>
      #endif
      #include <zlib.h>
    ]],
    [[
      z_stream zs;
      memset(&zs, 0, sizeof(zs));
      inflateInit2(&zs, MAX_WBITS + 32);
    ]]
  )],
  [
    AC_MSG_RESULT([yes])
    AC_DEFINE([HAVE_ZLIB], [1], [Define to 1 if you have zlib])
    ZLIB_LIBS="-lz"
  ],
  [
    if test "x$with_zlib" != "xcheck"; then
      AC_MSG_FAILURE([--with-zlib was given, but test for zlib failed])
    fi
    AC_MSG_RESULT([no])
  ])
  LIBS="$save_LIBS"
])
AC_SUBST(ZLIB_LIBS)

# bz2 support
AC_ARG_WITH([bz2],
  [AS_HELP_STRING([--with-bz2],
		  [support bz2 streams @<:@default=check@:>@])],
  [],
  [with_bz2=check])
AS_IF([test "x$with_bz2" != "xno"],[
  save_LIBS="$LIBS"
  LIBS="$LIBS -lbz2"
  AC_MSG_CHECKING([for BZ2_bzDecompressInit in -lbz2])
  AC_LINK_IFELSE([AC_LANG_PROGRAM(
    [[
      #ifdef HAVE_STRING_H
      #include <string.h>
      #endif
      #include <bzlib.h>
    ]],
    [[
      bz_stream zs;
      memset(&zs, 0, sizeof(zs));
      BZ2_bzDecompressInit(&zs, 0, 0);
    ]]
  )],
  [
    AC_MSG_RESULT([yes])
    AC_DEFINE([HAVE_LIBBZ2], [1], [Define to 1 if you have libbz2])
    LIBBZ2_LIBS="-lbz2"
  ],
  [
    if test "x$with_bz2" != "xcheck"; then
      AC_MSG_FAILURE([--with-bz2 was given, but test for bz2 failed])
    fi
    AC_MSG_RESULT([no])
  ])
  LIBS="$save_LIBS"
])
AC_SUBST(LIBBZ2_LIBS)

# lzma (xz) support
AC_ARG_WITH([lzma],
  [AS_HELP_STRING([--with-lzma],
		  [support xz streams @<:@default=check@:>@])],
  [],
  [with_lzma=check])
AS_IF([test "x$with_lzma" != "xno"],[
  save_LIBS="$LIBS"
  LIBS="$LIBS -llzma"
  AC_MSG_CHECKING([for lzma_stream_decoder in -llzma])
  AC_LINK_IFELSE([AC_LANG_PROGRAM(
    [[
      #ifdef HAVE_STRING_H
      #include <string.h>
      #endif
      #include <lzma.h>
    ]],
    [[
      lzma_stream zs;
      memset(&zs, 0, sizeof(zs));
      lzma_stream_decoder(&zs, UINT64_MAX, 0);
    ]]
  )],
  [
    AC_MSG_RESULT([yes])
    AC_DEFINE([HAVE_LIBLZMA], [1], [Define to 1 if you have liblzma])
    LIBLZMA_LIBS="-llzma"
  ],
  [
    if test "x$with_lzma" != "xcheck"; then
      AC_MSG_FAILURE([--with-lzma was given, but test for lzma failed])
    fi
    AC_MSG_RESULT([no])
  ])
  LIBS="$save_LIBS"
])
AC_SUBST(LIBLZMA_LIBS)

# check for WSAStartup / ws2_32
save_LIBS="$LIBS"
LIBS="$LIBS -lws2_32"
AC_MSG_CHECKING([for WSAStartup in -lws2_32])
AC_LINK_IFELSE([AC_LANG_PROGRAM(
  [[
    #include <winsock2.h>
  ]],
  [[
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2,2), &wsaData);
  ]]
)],
[
 AC_MSG_RESULT([yes])
 AC_DEFINE([HAVE_WSASTARTUP], [1], [Define to 1 if you have the `WSAStartup' function])
 WINSOCK_LIBS="-lws2_32"
],
[
 AC_MSG_RESULT([no])
])
LIBS="$save_LIBS"
AC_SUBST(WINSOCK_LIBS)

# check for GetIpNetTable / iphlpapi
save_LIBS="$LIBS"
LIBS="$LIBS -liphlpapi"
AC_MSG_CHECKING([for GetIpNetTable in -liphlpapi])
AC_LINK_IFELSE([AC_LANG_PROGRAM(
  [[
    #include <iphlpapi.h>
  ]],
  [[
    MIB_IPNETTABLE table;
    GetIpNetTable(&table, sizeof(table), TRUE);
  ]]
)],
[
 AC_MSG_RESULT([yes])
 AC_DEFINE([HAVE_GETIPNETTABLE], [1], [Define to 1 if you have the `GetIpNetTable' function.])
 IPHLPAPI_LIBS="-liphlpapi"
],
[
 AC_MSG_RESULT([no])
])
LIBS="$save_LIBS"
AC_SUBST(IPHLPAPI_LIBS)

# check for timeBeginPeriod
save_LIBS="$LIBS"
LIBS="$LIBS -lwinmm"
AC_MSG_CHECKING([for timeBeginPeriod in -lwinmm])
AC_LINK_IFELSE([AC_LANG_PROGRAM(
  [[
    #include <windows.h>
  ]],
  [[
    timeBeginPeriod(1);
  ]]
)],
[
 AC_MSG_RESULT([yes])
 AC_DEFINE([HAVE_TIMEBEGINPERIOD], [1], [Define to 1 if you have the `timeBeginPeriod' function.])
 WINMM_LIBS="-lwinmm"
],
[
 AC_MSG_RESULT([no])
])
LIBS="$save_LIBS"
AC_SUBST(WINMM_LIBS)

# check for DIOCGETSTATUSNV / libnv
save_LIBS="$LIBS"
LIBS="$LIBS -lnv"
AC_MSG_CHECKING([for DIOCGETSTATUSNV and -lnv])
AC_LINK_IFELSE([AC_LANG_PROGRAM(
  [[
    #include <sys/types.h>
    #include <sys/stat.h>
    #include <sys/ioctl.h>
    #include <sys/nv.h>
    #include <net/if.h>
    #include <net/pfvar.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <fcntl.h>
  ]],
  [[
    int pf_fd;
    nvlist_t *nvl;
    struct pfioc_nv nv;
    size_t nvlen;
    uint8_t buf[4096];
    void *data;
    int rc;
    if((pf_fd = open("/dev/pf", O_RDWR)) == -1)
      return -1;

    nvl = nvlist_create(0);
    data = nvlist_pack(nvl, &nvlen);
    memcpy(buf, data, nvlen);
    free(data);
    nv.data = buf;
    nv.len = nvlen;
    nv.size = sizeof(buf);
    rc = ioctl(pf_fd, DIOCGETSTATUSNV, &nv);
  ]]
)],
[
 AC_MSG_RESULT([yes])
 LIBNV_LIBS="-lnv"
],
[
 AC_MSG_RESULT([no])
])
LIBS="$save_LIBS"
AC_SUBST(LIBNV_LIBS)

AX_GCC_BUILTIN(__builtin_clz)

AC_ARG_ENABLE([threads],
  [AS_HELP_STRING([--disable-threads], [disable use of threads])])
if test "x$enable_threads" != "xno"; then
  AX_PTHREAD(
	[AC_DEFINE([HAVE_PTHREAD], [1], [Define to 1 if you have pthread])])
fi

AX_GCC_FUNC_ATTRIBUTE(const)
AX_GCC_FUNC_ATTRIBUTE(format)
AX_GCC_FUNC_ATTRIBUTE(malloc)
AX_GCC_FUNC_ATTRIBUTE(nonnull)
AX_GCC_FUNC_ATTRIBUTE(pure)

AC_CONFIG_FILES([
	Makefile
	scamper/Makefile])

AM_COND_IF([ENABLE_LIBS],
	[AC_CONFIG_FILES([
	lib/Makefile
	lib/libscamperctrl/Makefile
	lib/libscamperfile/Makefile
	])])

AM_COND_IF([ENABLE_PYTHON],
	[AC_CONFIG_FILES([
	lib/python/Makefile
	])])

AM_COND_IF([ENABLE_TESTS],
   	[AC_CONFIG_FILES([
	tests/Makefile
	])])

AM_COND_IF([ENABLE_UTILS],
	[AC_CONFIG_FILES([
	utils/Makefile
	utils/sc_ally/Makefile
	utils/sc_analysis_dump/Makefile
	utils/sc_attach/Makefile
	utils/sc_bdrmap/Makefile
	utils/sc_erosprober/Makefile
	utils/sc_filterpolicy/Makefile
	])])

AM_COND_IF([ENABLE_SC_HOIHO],
	[AC_CONFIG_FILES([
	utils/sc_hoiho/Makefile
	])])

AM_COND_IF([ENABLE_UTILS],
	[AC_CONFIG_FILES([
	utils/sc_ipiddump/Makefile
	])])

AM_COND_IF([ENABLE_SC_MINRTT],
	[AC_CONFIG_FILES([
	utils/sc_minrtt/Makefile
	])])

AM_COND_IF([ENABLE_UTILS],
	[AC_CONFIG_FILES([
	utils/sc_pinger/Makefile
	utils/sc_prefixprober/Makefile
	utils/sc_prefixscan/Makefile
	utils/sc_radargun/Makefile
	utils/sc_remoted/Makefile
	])])

AM_COND_IF([ENABLE_SC_RXIFD],
	[AC_CONFIG_FILES([
	utils/sc_rxifd/Makefile
	])])

AM_COND_IF([ENABLE_UTILS],
	[AC_CONFIG_FILES([
	utils/sc_speedtrap/Makefile
	utils/sc_tbitblind/Makefile
	utils/sc_tbitpmtud/Makefile
	utils/sc_tracediff/Makefile
	utils/sc_ttlexp/Makefile
	])])

AM_COND_IF([ENABLE_SC_UPTIME],
	[AC_CONFIG_FILES([
	utils/sc_uptime/Makefile
	])])

AM_COND_IF([ENABLE_UTILS],
	[AC_CONFIG_FILES([
	utils/sc_warts2csv/Makefile
	utils/sc_warts2json/Makefile
	utils/sc_warts2pcap/Makefile
	utils/sc_warts2text/Makefile
	utils/sc_wartscat/Makefile
	utils/sc_wartsdump/Makefile
	utils/sc_wartsfilter/Makefile
	utils/sc_wartsfix/Makefile
	])])

AC_OUTPUT
