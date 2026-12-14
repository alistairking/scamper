/*
 * libscamperctrl
 *
 * $Id: libscamperctrl_int.h,v 1.2 2026/11/07 23:59:29 mjl Exp $
 *
 *        Matthew Luckie
 *        mjl@luckie.org.nz
 *
 * Copyright (C) 2021-2026 Matthew Luckie. All rights reserved.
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

#ifndef __LIBSCAMPERCTRL_INT_H
#define __LIBSCAMPERCTRL_INT_H

#define MUX_HDRLEN             8 /* channel_id:4 + msglen:4 */

#define MUX_VP_UPDATE          0 /* remoted --> client */
#define MUX_VP_DEPART          1 /* remoted --> client */
#define MUX_GO                 2 /* remoted --> client */
#define MUX_CHANNEL_OPEN       3 /* remoted <-- client */
#define MUX_CHANNEL_CLOSE      4 /* remoted <-> client */

#define VP_ATTR_NAME           1
#define VP_ATTR_ARRIVAL        2
#define VP_ATTR_IPV4           3
#define VP_ATTR_IPV4_ASN       4
#define VP_ATTR_CC             5
#define VP_ATTR_ST             6
#define VP_ATTR_PLACE          7
#define VP_ATTR_LATLONG        8
#define VP_ATTR_SHORTNAME      9
#define VP_ATTR_TAG           10
#define VP_ATTR_IATA          11
#define VP_ATTR_IPV6          12
#define VP_ATTR_IPV6_ASN      13

#ifdef TEST_LIBSCAMPERCTRL
scamper_mux_t *scamper_mux_add_fd(scamper_ctrl_t *ctrl, int fd);
scamper_inst_t *scamper_inst_unix_fd(scamper_ctrl_t *ctrl,
				     const scamper_attp_t *attp,
				     const char *path, int fd);
uint32_t scamper_attp_listid_get(const scamper_attp_t *attp);
const char *scamper_attp_listname_get(const scamper_attp_t *attp);
const char *scamper_attp_listdescr_get(const scamper_attp_t *attp);
const char *scamper_attp_listmonitor_get(const scamper_attp_t *attp);
uint32_t scamper_attp_cycleid_get(const scamper_attp_t *attp);
uint32_t scamper_attp_priority_get(const scamper_attp_t *attp);
#endif /* TEST_LIBSCAMPERCTRL */

#endif /* __LIBSCAMPERCTRL_INT_H */
