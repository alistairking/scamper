/*
 * unit_warts : unit tests for libscamperctrl
 *
 * $Id: unit_libscamperctrl.c,v 1.16 2026/12/13 03:45:07 mjl Exp $
 *
 *        Matthew Luckie
 *        mjl@luckie.org.nz
 *
 * Copyright (C) 2026 Matthew Luckie
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 2.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "internal.h"

#include "utils.h"

#include "libscamperctrl.h"
#include "libscamperctrl_int.h"

typedef struct sc_test
{
  const char      *label;
  int            (*func)(void);
} sc_test_t;

typedef struct fake_scamper
{
  scamper_ctrl_t  *ctrl;
  scamper_inst_t  *inst;
  int              peer;
} fake_scamper_t;

typedef struct fake_mux
{
  scamper_ctrl_t  *ctrl;
  scamper_mux_t   *mux;
  scamper_vpset_t *vps;
  scamper_vp_t    *vp;
  scamper_inst_t  *inst;
  int              peer;
  int              own_ctrl;
} fake_mux_t;

static int cb_more, cb_data, cb_err, cb_eof, cb_bad;
static scamper_task_t *cb_task;
static char cb_payload[16];

/*
 * ctrl_cb
 *
 * record callbacks and retain task/data details for protocol assertions
 */
static void ctrl_cb(scamper_inst_t *inst, uint8_t type, scamper_task_t *task,
		    const void *data, size_t len)
{
  if(type == SCAMPER_CTRL_TYPE_DATA)
    {
      cb_data++;
      if(len >= sizeof(cb_payload))
	cb_bad = 1;
      else
	{
	  memcpy(cb_payload, data, len);
	  cb_payload[len] = '\0';
	}
      cb_task = task;
    }
  else if(type == SCAMPER_CTRL_TYPE_ERR)
    {
      cb_err++;
      cb_task = task;
      if(data == NULL || len >= sizeof(cb_payload))
	cb_bad = 1;
      else
	{
	  memcpy(cb_payload, data, len);
	  cb_payload[len] = '\0';
	}
    }
  else if(type == SCAMPER_CTRL_TYPE_MORE)
    cb_more++;
  else if(type == SCAMPER_CTRL_TYPE_EOF)
    cb_eof++;
  else
    cb_bad = 1;
  return;
}

/*
 * fd_select_until
 *
 * utility function to wait for select to indicate a file descriptor
 * is ready for read or write until the specified time.
 */
static int fd_select_until(int fd, int writing, const struct timeval *until)
{
  struct timeval tv, now;
  fd_set fds;
  int rc;

  for(;;)
    {
      gettimeofday_wrap(&now);
      if(timeval_cmp(until, &now) <= 0)
	return -1;
      timeval_sub_tv3(&tv, until, &now);
      FD_ZERO(&fds);
      FD_SET(fd, &fds);
      rc = select(fd + 1,
		  writing ? NULL : &fds,
		  writing ? &fds : NULL,
                  NULL, &tv);
      if(rc < 0 && errno == EINTR)
	continue;
      break;
    }

  return rc == 1 && FD_ISSET(fd, &fds) ? 0 : -1;
}

/*
 * fd_write_all
 *
 * utility function that writes to the file descriptor without blocking.
 */
static int fd_write_all(int fd, const void *vbuf, size_t len)
{
  const uint8_t *buf = vbuf;
  struct timeval until;
  ssize_t rc;

  gettimeofday_wrap(&until);
  until.tv_sec += 1;

  while(len > 0)
    {
      if(fd_select_until(fd, 1, &until) != 0)
	return -1;
      if((rc = write(fd, buf, len)) < 0 && (errno == EINTR || errno == EAGAIN))
	continue;
      if(rc <= 0)
	return -1;
      buf += rc;
      len -= rc;
    }

  return 0;
}

/*
 * fd_read_line
 *
 * utility function that reads a single line, waiting up to one second.
 * reads a character at a time to ensure we leave other content buffered
 * for subsequent reads.
 */
static int fd_read_line(int fd, char *buf, size_t len)
{
  struct timeval until;
  size_t off = 0;
  ssize_t rc;
  char c;

  gettimeofday_wrap(&until);
  until.tv_sec += 1;

  while(off + 1 < len)
    {
      if(fd_select_until(fd, 0, &until) != 0)
	return -1;
      if((rc = read(fd, &c, 1)) < 0 && (errno == EINTR || errno == EAGAIN))
	continue;
      if(rc != 1)
	return -1;
      buf[off++] = c;
      if(c == '\n')
	{
	  buf[off] = '\0';
	  return 0;
	}
    }

  return -1;
}

/*
 * fd_read_buf
 *
 * read an exact byte count, waiting up to one second.
 */
static int fd_read_buf(int fd, void *vbuf, size_t len)
{
  uint8_t *buf = vbuf;
  struct timeval until;
  ssize_t rc;

  gettimeofday_wrap(&until);
  until.tv_sec += 1;

  while(len > 0)
    {
      if(fd_select_until(fd, 0, &until) != 0)
        return -1;
      if((rc = read(fd, buf, len)) < 0 &&
         (errno == EINTR || errno == EAGAIN))
        continue;
      if(rc <= 0)
        return -1;
      buf += rc;
      len -= rc;
    }

  return 0;
}

/*
 * ctrl_wait_now
 *
 * call scamper_ctrl_wait with a short wait (0.1s) limit
 */
static int ctrl_wait_now(scamper_ctrl_t *ctrl)
{
  struct timeval tv;
  tv.tv_sec = 0;
  tv.tv_usec = 100000;
  return scamper_ctrl_wait(ctrl, &tv);
}

/*
 * fake_scamper_init
 *
 * initialise a socketpair-backed fake scamper instance.  wait for the
 * other end to send its initial attach line.
 */
static int fake_scamper_init(fake_scamper_t *fake)
{
  char line[128];
  int fds[2];

  fds[0] = -1;
  fds[1] = -1;

  /* reset state */
  memset(fake, 0, sizeof(*fake));
  fake->peer = -1;

  /* create a socketpair, set fake_scamper_t side of it to NONBLOCK */
  if((fake->ctrl = scamper_ctrl_alloc(ctrl_cb)) == NULL ||
     scamper_ctrl_isdone(fake->ctrl) == 0 || /* with no inst, we're done */
     socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0 ||
     fcntl_set(fds[1], O_NONBLOCK) != 0)
    goto err;

  /*
   * assign ownership of fds to their appropriate structs.
   * check fake->inst is not NULL later because scamper_inst_unix_fd will
   * close the fd if it fails.
   */
  fake->inst = scamper_inst_unix_fd(fake->ctrl, NULL, "socketpair", fds[0]);
  fds[0] = -1;
  fake->peer = fds[1];
  fds[1] = -1;

  if(fake->inst == NULL ||
     scamper_ctrl_isdone(fake->ctrl) != 0 || /* we're not done */
     ctrl_wait_now(fake->ctrl) != 0 ||
     fd_read_line(fake->peer, line, sizeof(line)) != 0 ||
     strcmp(line, "attach\n") != 0)
    goto err;

  return 0;

 err:
  if(fds[0] != -1) close(fds[0]);
  if(fds[1] != -1) close(fds[1]);
  return -1;
}

/*
 * fake_scamper_cleanup
 *
 * clean up the fake peer fd, instance, and controller.
 */
static void fake_scamper_cleanup(fake_scamper_t *fake)
{
  if(fake->peer != -1) close(fake->peer);
  if(fake->inst != NULL) scamper_inst_free(fake->inst);
  if(fake->ctrl != NULL) scamper_ctrl_free(fake->ctrl);
  return;
}

/*
 * fake_scamper_sendok
 *
 * pretend that scamper sent an OK line to the client
 */
static int fake_scamper_sendok(fake_scamper_t *fake)
{
  if(fd_write_all(fake->peer, "OK\n", 3) != 0 ||
     ctrl_wait_now(fake->ctrl) != 0)
    return -1;
  return 0;
}

/*
 * fake_mux_vp_attr_add
 *
 * helper function to embed an attribute in a VP update frame.
 */
static void fake_mux_vp_attr_add(uint8_t *buf, size_t *off, uint16_t type,
				 const char *value)
{
  size_t len = strlen(value) + 1;
  bytes_htons(buf + *off, type); *off += 2;
  memcpy(buf + *off, value, len); *off += len;
  return;
}

/*
 * fake_mux_vp_update_frame
 *
 * build the VP update used to initialize every fake mux peer.
 */
static size_t fake_mux_vp_update_frame(uint8_t *buf)
{
  size_t off = MUX_HDRLEN;

  bytes_htonl(buf, 0);
  bytes_htons(buf + off, MUX_VP_UPDATE); off += 2;
  bytes_htonl(buf + off, 42); off += 4;
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_NAME, "vp-main");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_ARRIVAL, "1793577600.000000");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_IPV4, "192.0.2.10");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_IPV4_ASN, "64500");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_CC, "NZ");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_ST, "WKO");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_PLACE, "Hamilton");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_LATLONG, "-37.86,175.33");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_SHORTNAME, "vp1");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_TAG, "edge");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_TAG, "test");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_IATA, "HLZ");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_IPV6, "2001:db8::10");
  fake_mux_vp_attr_add(buf, &off, VP_ATTR_IPV6_ASN, "64501");
  bytes_htonl(buf + 4, off - MUX_HDRLEN);

  return off;
}

/*
 * fake_mux_handshake
 *
 * send one VP update frame and a GO message.
 */
static int fake_mux_handshake(int fd)
{
  uint8_t frame[2048];
  size_t len = fake_mux_vp_update_frame(frame);
  bytes_htonl(frame + len, 0);
  bytes_htonl(frame + len + 4, 2);
  bytes_htons(frame + len + 8, MUX_GO);
  return fd_write_all(fd, frame, len + MUX_HDRLEN + 2);
}

/*
 * fake_mux_init
 *
 * initialise a socketpair-backed fake mux instance, optionally
 * sharing an existing controller.  follows a similar approach to
 * fake_scamper_init.
 */
static int fake_mux_init(fake_mux_t *fake, scamper_ctrl_t *ctrl)
{
  int fds[2];

  fds[0] = -1;
  fds[1] = -1;

  /* reset state */
  memset(fake, 0, sizeof(*fake));
  fake->peer = -1;

  if(ctrl == NULL)
    {
      if((fake->ctrl = scamper_ctrl_alloc(ctrl_cb)) == NULL)
        return -1;
      fake->own_ctrl = 1;
    }
  else
    fake->ctrl = ctrl;

  if(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0 ||
     fcntl_set(fds[1], O_NONBLOCK) != 0 ||
     fake_mux_handshake(fds[1]) != 0)
    goto err;

  fake->mux = scamper_mux_add_fd(fake->ctrl, fds[0]);
  fds[0] = -1; /* scamper_mux_add_fd takes ownership of the descriptor */
  if(fake->mux == NULL)
    goto err;
  fake->peer = fds[1];
  fds[1] = -1;

  if((fake->vps = scamper_vpset_get(fake->mux)) == NULL ||
     (fake->vp = scamper_vpset_vp_get(fake->vps, 0)) == NULL)
    goto err;

  return 0;

 err:
  if(fds[0] != -1) close(fds[0]);
  if(fds[1] != -1) close(fds[1]);
  return -1;
}

/*
 * fake_mux_cleanup
 *
 * clean up the fake peer fd, vpset, instance, and controller.
 */
static void fake_mux_cleanup(fake_mux_t *fake)
{
  if(fake->inst != NULL) scamper_inst_free(fake->inst);
  if(fake->vps != NULL) scamper_vpset_free(fake->vps);
  if(fake->own_ctrl != 0 && fake->ctrl != NULL)
    scamper_ctrl_free(fake->ctrl);
  if(fake->peer != -1) close(fake->peer);

  /* reset the struct */
  memset(fake, 0, sizeof(*fake));
  fake->peer = -1;
  return;
}

/*
 * check_protocol_framing
 *
 * test to check correct behaviour with fragmented lines, partial
 * lines, and multiple lines per read.
 */
static int check_protocol_framing(void)
{
  fake_scamper_t fake;
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 ||
     fd_write_all(fake.peer, "O", 1) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_write_all(fake.peer, "K\nM", 3) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || cb_more != 0 ||
     fd_write_all(fake.peer, "ORE\n", 4) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || cb_more != 1 ||
     fd_write_all(fake.peer, "MORE\nMORE\n", 10) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || cb_more != 3 || cb_bad != 0)
    goto done;
  rc = 0;

 done:
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_task_data
 *
 * basic test to check task command framing, ID assignment, and DATA
 * response parsing.
 */
static int check_task_data(void)
{
  scamper_task_t *task = NULL;
  fake_scamper_t fake;
  char line[128];
  int rc = -1;

  /*
   * send a simple trace command, get an expected ID value.
   * check the task retains the command string, and then check that the
   * data we get back for the test is for this task.
   */
  if(fake_scamper_init(&fake) != 0 ||
     fake_scamper_sendok(&fake) != 0 ||
     (task = scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL)) == NULL ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     strcmp(line, "trace 192.0.2.1\n") != 0 ||
     fd_write_all(fake.peer, "OK id-1\n", 8) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     scamper_task_use(task) != task ||
     scamper_task_cmd_get(task, line, 0) != NULL || /* expect NULL */
     scamper_task_cmd_get(task, line, sizeof(line)) != line ||
     strcmp(line, "trace 192.0.2.1") != 0 ||
     fd_write_all(fake.peer, "DATA 8 id-1\n#86)C\n`\n", 20) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     cb_data != 1 || cb_bad != 0 || strcmp(cb_payload, "abc") != 0 ||
     cb_task != task)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_deferred_halt
 *
 * test to check that halting a task after the task has been sent to
 * scamper but before scamper has assigned the task an ID waits until
 * its remote ID is assigned, and then has the halt command sent.
 */
static int check_deferred_halt(void)
{
  fake_scamper_t fake;
  scamper_task_t *task = NULL;
  char line[128];
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 ||
     fake_scamper_sendok(&fake) != 0 ||
     (task = scamper_inst_do(fake.inst, "ping 192.0.2.1", NULL)) == NULL ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     strcmp(line, "ping 192.0.2.1\n") != 0 ||
     scamper_task_use(task) != task || scamper_task_halt(task) != 0 ||
     fd_write_all(fake.peer, "OK id-123\n", 10) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || /* read OK id-123 */
     ctrl_wait_now(fake.ctrl) != 0 || /* send the halt 123 command */
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     strcmp(line, "halt 123\n") != 0)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_task_command_validation
 *
 * simple tests to check that libscamperctrl rejects invalid commands.
 * also check that libscamperctrl routes a ERR response to the correct
 * task.
 */
static int check_task_command_validation(void)
{
  fake_scamper_t fake;
  scamper_task_t *task = NULL;
  char line[128];
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 ||
     fake_scamper_sendok(&fake) != 0 ||
     scamper_inst_do(fake.inst, "attach", NULL) != NULL ||
     scamper_inst_do(fake.inst, "HaLt 1", NULL) != NULL ||
     scamper_inst_do(fake.inst, "done", NULL) != NULL ||
     scamper_inst_do(fake.inst, "\r\n", NULL) != NULL ||
     (task = scamper_inst_do(fake.inst, "ping 192.0.2.3\r\n", NULL)) == NULL ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     strcmp(line, "ping 192.0.2.3\n") != 0 ||
     scamper_task_use(task) != task ||
     fd_write_all(fake.peer, "ERR bad task\n", 13) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     cb_err != 1 || cb_more != 1 || cb_bad != 0 || cb_task != task ||
     strcmp(cb_payload, "bad task") != 0)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_eof
 *
 * simple test to check that closing fake scamper fd produces an EOF
 * callback.
 */
static int check_eof(void)
{
  fake_scamper_t fake;
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 || fake_scamper_sendok(&fake) != 0)
    goto done;
  close(fake.peer);
  fake.peer = -1;
  if(ctrl_wait_now(fake.ctrl) != 0 || cb_eof != 1 || cb_bad != 0)
    goto done;
  rc = 0;

 done:
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_type_names
 *
 * simple test to check strings for control callback types.
 */
static int check_type_names(void)
{
  if(strcmp(scamper_ctrl_type_tostr(SCAMPER_CTRL_TYPE_DATA), "data") != 0 ||
     strcmp(scamper_ctrl_type_tostr(SCAMPER_CTRL_TYPE_MORE), "more") != 0 ||
     strcmp(scamper_ctrl_type_tostr(SCAMPER_CTRL_TYPE_ERR), "err") != 0 ||
     strcmp(scamper_ctrl_type_tostr(SCAMPER_CTRL_TYPE_EOF), "eof") != 0 ||
     strcmp(scamper_ctrl_type_tostr(SCAMPER_CTRL_TYPE_FATAL), "fatal") != 0 ||
     scamper_ctrl_type_tostr(0) != NULL ||
     scamper_ctrl_type_tostr(255) != NULL)
    return -1;
  return 0;
}

/*
 * check_ctrl_param
 *
 * check that setting a param to ctrl works correctly.
 */
static int check_ctrl_param(void)
{
  scamper_ctrl_t *ctrl;
  int token, rc = -1;
  void *param = &token;

  if((ctrl = scamper_ctrl_alloc(ctrl_cb)) == NULL ||
     scamper_ctrl_param_get(ctrl) != NULL)
    goto done;
  scamper_ctrl_param_set(ctrl, param);
  if(scamper_ctrl_param_get(ctrl) != param)
    goto done;
  rc = 0;

 done:
  scamper_ctrl_free(ctrl);
  return rc;
}

/*
 * check_attp:
 *
 * check attach parameter validation, setters, and getters.
 */
static int check_attp(void)
{
  scamper_attp_t *attp = NULL;
  const char *value;
  char valid[] = "test-list";
  char invalid[] = "bad\nname";
  int rc = -1;

  /* check the attp that take a string parameter */
  if((attp = scamper_attp_alloc()) == NULL ||
     scamper_attp_listname_get(attp) != NULL ||
     scamper_attp_listname_set(attp, valid) != 0 ||
     (value = scamper_attp_listname_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     (value = scamper_attp_listname_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     scamper_attp_listname_set(attp, invalid) == 0 ||
     (value = scamper_attp_listname_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     scamper_attp_listdescr_get(attp) != NULL ||
     scamper_attp_listdescr_set(attp, valid) != 0 ||
     (value = scamper_attp_listdescr_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     (value = scamper_attp_listdescr_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     scamper_attp_listdescr_set(attp, invalid) == 0 ||
     (value = scamper_attp_listdescr_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     scamper_attp_listmonitor_get(attp) != NULL ||
     scamper_attp_listmonitor_set(attp, valid) != 0 ||
     (value = scamper_attp_listmonitor_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     (value = scamper_attp_listmonitor_get(attp)) == NULL ||
     strcmp(value, valid) != 0 ||
     scamper_attp_listmonitor_set(attp, invalid) == 0 ||
     (value = scamper_attp_listmonitor_get(attp)) == NULL ||
     strcmp(value, valid) != 0)
    goto done;

  /* check the attp that take a uint32_t parameter */
  if(scamper_attp_listid_get(attp) != 0)
    goto done;
  scamper_attp_listid_set(attp, 1);
  if(scamper_attp_listid_get(attp) != 1 ||
     scamper_attp_cycleid_get(attp) != 0)
    goto done;
  scamper_attp_cycleid_set(attp, 2);
  if(scamper_attp_cycleid_get(attp) != 2 ||
     scamper_attp_priority_get(attp) != 0)
    goto done;
  scamper_attp_priority_set(attp, 3);
  if(scamper_attp_priority_get(attp) != 3)
    goto done;

  rc = 0;

 done:
  if(attp != NULL) scamper_attp_free(attp);
  return rc;
}

/*
 * mux_read_frame
 *
 * receive and decode one mux frame
 */
static int mux_read_frame(int fd, uint32_t *chan, uint8_t *body, size_t bodylen)
{
  uint8_t hdr[MUX_HDRLEN];
  uint32_t len;

  if(fd_read_buf(fd, hdr, sizeof(hdr)) != 0)
    return -1;
  *chan = bytes_ntohl(hdr);
  len = bytes_ntohl(hdr + 4);
  if(len > bodylen || fd_read_buf(fd, body, len) != 0)
    return -1;

  return len;
}

/*
 * mux_write_frame
 *
 * encode and send one mux frame
 */
static int mux_write_frame(int fd, uint32_t chan, const uint8_t *body,
                           uint32_t len)
{
  uint8_t hdr[MUX_HDRLEN];
  bytes_htonl(hdr, chan);
  bytes_htonl(hdr + 4, len);
  return fd_write_all(fd, hdr, sizeof(hdr)) == 0 &&
    (len == 0 || fd_write_all(fd, body, len) == 0) ? 0 : -1;
}

/*
 * fake_mux_channel_open
 *
 * open the fake VP channel and verify the channel-open frame, on 42.
 */
static int fake_mux_channel_open(fake_mux_t *fake)
{
  uint8_t body[16];
  uint32_t chan;

  if(fake->inst != NULL ||
     (fake->inst = scamper_inst_vp(fake->ctrl, fake->vp)) == NULL ||
     ctrl_wait_now(fake->ctrl) != 0 ||
     mux_read_frame(fake->peer, &chan, body, sizeof(body)) != 10 ||
     chan != 0 || bytes_ntohs(body) != MUX_CHANNEL_OPEN ||
     bytes_ntohl(body + 2) != 42 || bytes_ntohl(body + 6) != 1)
    return -1;

  return 0;
}

/*
 * check_mux
 *
 * tests covering basic VP updates, channel open/done, task DATA,
 * departure, and close.
 */
static int check_mux(void)
{
  fake_mux_t fake, fake2;
  scamper_vp_t *vp_ref = NULL, *vp;
  scamper_task_t *task = NULL;
  uint8_t body[256];
  uint32_t chan;
  int len, i, rc = -1;

  /* zero out the fake muxes */
  memset(&fake, 0, sizeof(fake)); fake.peer = -1;
  memset(&fake2, 0, sizeof(fake2)); fake2.peer = -1;

  /* both muxes should have one VP */
  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_init(&fake2, fake.ctrl) != 0 ||
     scamper_vpset_vp_count(fake.vps) != 1 ||
     scamper_vpset_vp_get(fake.vps, 1) != NULL ||
     scamper_vpset_vp_count(fake2.vps) != 1)
    goto done;

  /* check the attributes made their way through */
  if(strcmp(scamper_vp_name_get(fake.vp), "vp-main") != 0 ||
     strcmp(scamper_vp_shortname_get(fake.vp), "vp1") != 0 ||
     strcmp(scamper_vp_ipv4_get(fake.vp), "192.0.2.10") != 0 ||
     strcmp(scamper_vp_asn4_get(fake.vp), "64500") != 0 ||
     strcmp(scamper_vp_ipv6_get(fake.vp), "2001:db8::10") != 0 ||
     strcmp(scamper_vp_asn6_get(fake.vp), "64501") != 0 ||
     strcmp(scamper_vp_cc_get(fake.vp), "NZ") != 0 ||
     strcmp(scamper_vp_st_get(fake.vp), "WKO") != 0 ||
     strcmp(scamper_vp_place_get(fake.vp), "Hamilton") != 0 ||
     strcmp(scamper_vp_latlong_get(fake.vp), "-37.86,175.33") != 0 ||
     strcmp(scamper_vp_iata_get(fake.vp), "HLZ") != 0 ||
     scamper_vp_tagc_get(fake.vp) != 2 ||
     strcmp(scamper_vp_tag_get(fake.vp, 0), "edge") != 0 ||
     strcmp(scamper_vp_tag_get(fake.vp, 1), "test") != 0 ||
     scamper_vp_tag_get(fake.vp, 2) != NULL ||
     (vp_ref = scamper_vp_use(fake.vp)) != fake.vp)
    goto done;
  scamper_vp_free(vp_ref); vp_ref = NULL;

  /* open a channel using the VP on both muxes */
  if(fake_mux_channel_open(&fake) != 0 ||
     fake_mux_channel_open(&fake2) != 0 ||
     scamper_inst_is_muxvp(fake.inst) != 1 ||
     scamper_inst_is_unix(fake.inst) != 0 ||
     scamper_inst_is_inet(fake.inst) != 0 ||
     scamper_inst_is_remote(fake.inst) != 0 ||
     scamper_inst_type_get(fake.inst) != SCAMPER_INST_TYPE_MUXVP ||
     strcmp(scamper_inst_name_get(fake.inst), "vp-main") != 0 ||
     scamper_inst_ctrl_get(fake.inst) != fake.ctrl ||
     scamper_inst_vp_get(fake.inst) != fake.vp)
    goto done;

  /* don't need the VP sets anymore */
  scamper_vpset_free(fake.vps); fake.vps = NULL;
  scamper_vpset_free(fake2.vps); fake2.vps = NULL;

  /* check that if we set a parameter, it is stored */
  scamper_inst_param_set(fake.inst, &fake.peer);
  if(scamper_inst_param_get(fake.inst) != &fake.peer)
    goto done;

  /*
   * we should not be able to issue a measurement on mux 2 after
   * signalling done
   */
  if(scamper_inst_done(fake2.inst) != 0 ||
     scamper_inst_isdone(fake2.inst) != 1 ||
     scamper_inst_do(fake2.inst, "ping 192.0.2.1", NULL) != NULL ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     mux_read_frame(fake2.peer, &chan, body, sizeof(body)) != 5 ||
     chan != 1 || memcmp(body, "done\n", 5) != 0 ||
     mux_write_frame(fake2.peer, 1, (const uint8_t *)"OK\n", 3) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0)
    goto done;

  /*
   * we should be able to issue a measurement on mux 1 because we have
   * not signalled done
   */
  if((task = scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL)) == NULL ||
     scamper_task_use(task) != task)
    goto done;

  /* check that we can attach a parameter to the task */
  scamper_task_param_set(task, &fake.peer);
  if(scamper_task_param_get(task) != &fake.peer)
    goto done;

  /* we should see the trace command come through, send a fake response */
  if(ctrl_wait_now(fake.ctrl) != 0 ||
     (len = mux_read_frame(fake.peer, &chan, body, sizeof(body))) < 2 ||
     chan != 1 || body[len - 1] != '\n' ||
     (body[len - 1] = '\0', strcmp((char *)body, "trace 192.0.2.1") != 0) ||
     mux_write_frame(fake.peer, 1,
                     (const uint8_t *)"OK id-7\nDATA 8 id-7\n#86)C\n`\n",
                     28) != 0)
    goto done;

  /* queue fake VP departure on channel one */
  bytes_htons(body, MUX_VP_DEPART);
  bytes_htonl(body + 2, 42);
  if(mux_write_frame(fake.peer, 0, body, 6) != 0)
    goto done;

  /* queue channel close messages on both muxes */
  bytes_htons(body, MUX_CHANNEL_CLOSE);
  bytes_htonl(body + 2, 1);
  if(mux_write_frame(fake.peer, 0, body, 6) != 0 ||
     mux_write_frame(fake2.peer, 0, body, 6) != 0)
    goto done;

  /*
   * make sure that we get data ("abc") for the trace we sent, and
   * that we got eof from both channels.
   */
  for(i = 0; i < 10 && cb_eof < 2; i++)
    if(ctrl_wait_now(fake.ctrl) != 0)
      goto done;
  if(cb_data != 1 || cb_task != task ||
     cb_bad != 0 || strcmp(cb_payload, "abc") != 0 || cb_eof != 2 ||
     (vp = scamper_inst_vp_get(fake.inst)) == NULL ||
     strcmp(scamper_vp_name_get(vp), "vp-main") != 0)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  if(vp_ref != NULL) scamper_vp_free(vp_ref);
  fake_mux_cleanup(&fake2);
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_mux_channel_close_race
 *
 * remove a channel, at the same time while the remote scamper sends
 * a channel close.
 */
static int check_mux_channel_close_race(void)
{
  fake_mux_t fake;
  uint8_t body[256];
  uint32_t chan;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0 ||
     scamper_ctrl_remove(fake.ctrl, fake.inst) != 0)
    goto done;

  /* queue the remote close while the controller's close is pending. */
  bytes_htons(body, MUX_CHANNEL_CLOSE);
  bytes_htonl(body + 2, 1);
  if(mux_write_frame(fake.peer, 0, body, 6) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || cb_eof != 0 || cb_bad != 0 ||
     mux_read_frame(fake.peer, &chan, body, sizeof(body)) != 6 ||
     chan != 0 || bytes_ntohs(body) != MUX_CHANNEL_CLOSE ||
     bytes_ntohl(body + 2) != 1)
    goto done;

  /* freeing the removed instance must not follow a stale channel pointer. */
  scamper_inst_free(fake.inst); fake.inst = NULL;
  rc = 0;

 done:
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_halt_after_inst_free
 *
 * halting a task that scamper has not yet assigned an ID to, after its
 * instance has been freed, must report that the task has no instance
 * rather than following a pointer to the freed instance.
 */
static int check_halt_after_inst_free(void)
{
  scamper_task_t *task = NULL;
  fake_scamper_t fake;
  char line[128];
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 ||
     fake_scamper_sendok(&fake) != 0 ||
     (task = scamper_inst_do(fake.inst, "ping 192.0.2.1", NULL)) == NULL ||
     scamper_task_use(task) != task ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     strcmp(line, "ping 192.0.2.1\n") != 0)
    goto done;
  scamper_inst_free(fake.inst); fake.inst = NULL;
  if(scamper_task_halt(task) != -2)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_mux_halt_waitok_after_remove
 *
 * the same as check_halt_after_inst_free, but for a mux VP that is
 * removed and then freed.
 */
static int check_mux_halt_waitok_after_remove(void)
{
  scamper_task_t *task = NULL;
  fake_mux_t fake;
  uint8_t body[64];
  uint32_t chan;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0 ||
     (task = scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL)) == NULL ||
     scamper_task_use(task) != task ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     mux_read_frame(fake.peer, &chan, body, sizeof(body)) <= 0 || chan != 1 ||
     scamper_ctrl_remove(fake.ctrl, fake.inst) != 0)
    goto done;
  scamper_inst_free(fake.inst); fake.inst = NULL;
  if(scamper_task_halt(task) != -2)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_mux_remove_queued_task
 *
 * removing a mux VP must discard commands that have not yet been
 * written to the shared mux socket before the instance is freed.
 */
static int check_mux_remove_queued_task(void)
{
  fake_mux_t fake;
  uint8_t body[16];
  uint32_t chan;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0 ||
     scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL) == NULL ||
     scamper_ctrl_remove(fake.ctrl, fake.inst) != 0)
    goto done;
  scamper_inst_free(fake.inst); fake.inst = NULL;
  if(ctrl_wait_now(fake.ctrl) != 0 ||
     mux_read_frame(fake.peer, &chan, body, sizeof(body)) != 6 ||
     chan != 0 || bytes_ntohs(body) != MUX_CHANNEL_CLOSE ||
     bytes_ntohl(body + 2) != 1)
    goto done;
  rc = 0;

 done:
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_mux_halt_after_remove
 *
 * halting a task that was still queued when its mux VP was removed
 * must not follow the cleared channel pointer.  the task was purged,
 * so it no longer has an instance.
 */
static int check_mux_halt_after_remove(void)
{
  scamper_task_t *task = NULL;
  fake_mux_t fake;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0 ||
     (task = scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL)) == NULL ||
     scamper_task_use(task) != task ||
     scamper_ctrl_remove(fake.ctrl, fake.inst) != 0 ||
     scamper_task_halt(task) != -2)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_mux_free_queued_task
 *
 * freeing (without first removing) a mux VP must also discard
 * commands not yet written to the shared mux socket.
 */
static int check_mux_free_queued_task(void)
{
  fake_mux_t fake;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0 ||
     scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL) == NULL)
    goto done;
  scamper_inst_free(fake.inst); fake.inst = NULL;
  if(ctrl_wait_now(fake.ctrl) != 0)
    goto done;
  rc = 0;

 done:
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_mux_done_after_remove
 *
 * signalling done on a mux VP after it has been removed must fail
 * cleanly instead of dereferencing the cleared channel pointer.
 */
static int check_mux_done_after_remove(void)
{
  fake_mux_t fake;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0 ||
     scamper_ctrl_remove(fake.ctrl, fake.inst) != 0 ||
     scamper_inst_done(fake.inst) != -1 ||
     strcmp(scamper_inst_strerror(fake.inst), "channel is closed") != 0)
    goto done;
  rc = 0;

 done:
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_mux_command_after_channel_close
 *
 * a command attempted after the remote closes a channel must fail
 * cleanly instead of dereferencing the cleared channel pointer.
 */
static int check_mux_command_after_channel_close(void)
{
  fake_mux_t fake;
  uint8_t body[6];
  struct timeval tv;
  fd_set fds;
  int rc = -1;

  if(fake_mux_init(&fake, NULL) != 0 ||
     fake_mux_channel_open(&fake) != 0)
    goto done;

  bytes_htons(body, MUX_CHANNEL_CLOSE);
  bytes_htonl(body + 2, 1);
  FD_ZERO(&fds);
  FD_SET(fake.peer, &fds);
  tv.tv_sec = 0;
  tv.tv_usec = 100000;
  if(mux_write_frame(fake.peer, 0, body, sizeof(body)) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || cb_eof != 1 || cb_bad != 0 ||
     select(fake.peer + 1, &fds, NULL, NULL, &tv) != 0 ||
     scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL) != NULL ||
     strcmp(scamper_inst_strerror(fake.inst), "channel is closed") != 0)
    goto done;

  rc = 0;

 done:
  fake_mux_cleanup(&fake);
  return rc;
}

/*
 * check_halt_err_race
 *
 * scamper replies "ERR no task" to a halt for a task that finished
 * before the halt arrived.  that must not be reported as an error, or
 * be mistaken for a reply to a task command, and the task's data must
 * still be delivered.
 */
static int check_halt_err_race(void)
{
  scamper_task_t *task = NULL;
  fake_scamper_t fake;
  char line[128];
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 ||
     fake_scamper_sendok(&fake) != 0 ||
     /* send the command */
     (task = scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL)) == NULL ||
     scamper_task_use(task) != task ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     /* read the task id */
     fd_write_all(fake.peer, "OK id-5\n", 8) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     /* issue the halt */
     scamper_task_halt(task) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     strcmp(line, "halt 5\n") != 0 ||
     /* send an ERR command, pretending that the DATA is on its way */
     fd_write_all(fake.peer, "ERR no task id-5\n", 17) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 || cb_err != 0 || cb_bad != 0 ||
     /* send the DATA and ensure we get it */
     fd_write_all(fake.peer, "DATA 8 id-5\n#86)C\n`\n", 20) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     cb_data != 1 || cb_task != task || cb_bad != 0)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_task_err_detach
 *
 * a task that scamper does not accept is done, and no longer refers
 * to its instance, so halting it later does not follow a pointer to a
 * freed instance.
 */
static int check_task_err_detach(void)
{
  scamper_task_t *task = NULL;
  fake_scamper_t fake;
  char line[128];
  int rc = -1;

  if(fake_scamper_init(&fake) != 0 ||
     fake_scamper_sendok(&fake) != 0 ||
     (task = scamper_inst_do(fake.inst, "trace 192.0.2.1", NULL)) == NULL ||
     scamper_task_use(task) != task ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     fd_read_line(fake.peer, line, sizeof(line)) != 0 ||
     fd_write_all(fake.peer, "ERR bad\n", 8) != 0 ||
     ctrl_wait_now(fake.ctrl) != 0 ||
     cb_err != 1 || cb_task != task || strcmp(cb_payload, "bad") != 0)
    goto done;
  scamper_inst_free(fake.inst); fake.inst = NULL;
  if(scamper_task_halt(task) != -2)
    goto done;
  rc = 0;

 done:
  if(task != NULL) scamper_task_free(task);
  fake_scamper_cleanup(&fake);
  return rc;
}

/*
 * check_unexpected_ok_err
 *
 * an OK or ERR with no command waiting for a reply is a protocol
 * error, reported as fatal rather than dereferencing an empty list.
 */
static int check_unexpected_ok_err(void)
{
  const char *replies[] = {"OK\n", "ERR x\n"};
  fake_scamper_t fake;
  size_t i;

  for(i=0; i<sizeof(replies) / sizeof(char *); i++)
    {
      cb_bad = 0;
      if(fake_scamper_init(&fake) != 0 ||
	 fake_scamper_sendok(&fake) != 0 ||
	 fd_write_all(fake.peer, replies[i], strlen(replies[i])) != 0)
	{
	  fake_scamper_cleanup(&fake);
	  return -1;
	}
      ctrl_wait_now(fake.ctrl);
      fake_scamper_cleanup(&fake);
      if(cb_bad != 1)
	return -1;
    }

  return 0;
}

int main(int argc, char *argv[])
{
  sc_test_t tests[] = {
    {"control type names", check_type_names},
    {"control parameter setting", check_ctrl_param},
    {"attach parameters", check_attp},
    {"fragmented and combined protocol lines", check_protocol_framing},
    {"task ID and DATA response", check_task_data},
    {"deferred task halt", check_deferred_halt},
    {"task command validation", check_task_command_validation},
    {"EOF callback", check_eof},
    {"mux VP and channel API", check_mux},
    {"mux channel close race", check_mux_channel_close_race},
    {"halt after instance freed", check_halt_after_inst_free},
    {"mux halt after removal, task sent", check_mux_halt_waitok_after_remove},
    {"mux removal purges queued task", check_mux_remove_queued_task},
    {"mux halt queued task after removal", check_mux_halt_after_remove},
    {"mux free purges queued task", check_mux_free_queued_task},
    {"mux done after removal", check_mux_done_after_remove},
    {"mux command after channel close", check_mux_command_after_channel_close},
    {"ERR reply to a halt", check_halt_err_race},
    {"ERR reply detaches task", check_task_err_detach},
    {"unexpected OK and ERR", check_unexpected_ok_err},
  };
  size_t i, testc = sizeof(tests) / sizeof(sc_test_t);
  int failed = 0;

#ifdef DMALLOC
  unsigned long start_mem, stop_mem;
#endif

  for(i=0; i<testc; i++)
    {
#ifdef DMALLOC
      dmalloc_get_stats(NULL, NULL, NULL, NULL,
			&start_mem, NULL, NULL, NULL, NULL);
#endif

      cb_more = cb_data = cb_err = cb_eof = cb_bad = 0;
      cb_task = NULL;
      cb_payload[0] = '\0';
      if(tests[i].func() != 0)
	{
	  printf("FAIL: %s\n", tests[i].label);
	  failed++;
	  continue;
	}

#ifdef DMALLOC
      dmalloc_get_stats(NULL, NULL, NULL, NULL,
			&stop_mem, NULL, NULL, NULL, NULL );
      if(start_mem != stop_mem)
	{
	  printf("memory leak: %s\n", tests[i].label);
	  failed++;
	}
#endif
    }

  if(failed != 0)
    return -1;

  printf("OK\n");
  return 0;
}
