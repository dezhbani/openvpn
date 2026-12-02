/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single TCP/UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#ifndef SPLITAPP_H
#define SPLITAPP_H

#ifdef _WIN32

#include <stdbool.h>
#include <windows.h>

/**
 * Per-application split tunneling (Windows, needs the ovpnsplit driver).
 *
 * Only the listed executables use the VPN; every other process is redirected
 * to the physical adapter by the driver.
 *
 * @param apps       absolute paths of the executables that must use the VPN
 * @param n          number of paths
 * @param vpn_index  interface index of the VPN adapter (never chosen as the
 *                   "physical" adapter)
 * @return true on success
 */
bool splitapp_enable(const char *const *apps, int n, unsigned long vpn_index);

/** Stop redirecting; safe to call when not enabled. */
void splitapp_disable(void);

#endif /* _WIN32 */
#endif /* SPLITAPP_H */
