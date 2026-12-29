"""
Checks the watchers, the typed ping and the status calls of the installed package without a tailnet.
Run it with `python -m unittest discover ts_python/tests` or `pytest ts_python/tests` after installing
the package.
"""

import asyncio
import gc
import os
import socket
import unittest

os.environ.setdefault('TS_RS_EXPERIMENT', 'this_is_unstable_software')
os.environ.setdefault('TS_DISABLE_PORTMAPPER', '1')

import tailscale

# A call that hangs fails its test after this many seconds.
LIMIT = 20


class OfflineDeviceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # A control server that accepts connections and never answers them.
        control = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(control.close)
        self.control_url = f'http://127.0.0.1:{control.getsockname()[1]}'
        self.device = await self.connect()

    async def connect(self, **options):
        return await tailscale.connect(control_server_url=self.control_url, **options)

    async def assert_waits(self, *waits):
        """Check that every one of `waits` is still waiting once the event loop had time to run."""
        done, _ = await asyncio.wait(waits, timeout=0.2)
        self.assertEqual(done, set())

    async def test_a_new_device_has_no_client_version_and_no_traffic(self):
        self.assertIsNone(self.device.client_version())
        self.assertIsNone(self.device.watch_client_version().current())
        self.assertEqual(
            await self.device.engine_status(),
            {'rx_bytes': 0, 'tx_bytes': 0, 'live_derps': 0, 'live_peers': {}},
        )

    async def test_close_ends_every_waiting_next(self):
        watcher = self.device.watch_client_version()
        waits = [asyncio.ensure_future(watcher.next()) for _ in range(3)]
        await self.assert_waits(*waits)

        watcher.close()
        self.assertEqual(await asyncio.wait_for(asyncio.gather(*waits), LIMIT), [None] * 3)
        self.assertIsNone(await asyncio.wait_for(watcher.next(), LIMIT))
        watcher.close()

    async def test_a_cancelled_next_leaves_the_watcher_usable(self):
        watcher = self.device.watch_client_version()
        for _ in range(20):
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(watcher.next(), 0.001)
        waiting = asyncio.ensure_future(watcher.next())
        await self.assert_waits(waiting)
        watcher.close()
        self.assertIsNone(await asyncio.wait_for(waiting, LIMIT))

    async def test_a_watcher_ends_with_its_device(self):
        watcher = self.device.watch_client_version()
        waiting = asyncio.ensure_future(watcher.next())
        await self.assert_waits(waiting)

        self.device = None
        gc.collect()
        self.assertIsNone(await asyncio.wait_for(waiting, LIMIT))

    async def test_watch_ipn_bus_answers_during_the_first_registration(self):
        mask = tailscale.NOTIFY_INITIAL_STATE | tailscale.NOTIFY_PEER_WIREGUARD_STATE
        watcher = await asyncio.wait_for(self.device.watch_ipn_bus(mask), LIMIT)
        first = await asyncio.wait_for(watcher.next(), LIMIT)
        self.assertEqual(first, {'state': 'Connecting'})
        waiting = asyncio.ensure_future(watcher.next())
        await self.assert_waits(waiting)
        watcher.close()
        self.assertIsNone(await asyncio.wait_for(waiting, LIMIT))

    async def test_typed_ping_refuses_bad_arguments_and_times_out(self):
        for arguments in [
            ('100.64.0.2', 'unknown', 50),
            ('100.64.0.2', '', 50),
            ('no address', 'disco', 50),
            ('100.64.0.2', 'disco', 50),
        ]:
            with self.subTest(arguments), self.assertRaises(ValueError):
                await asyncio.wait_for(self.device.ping_typed(*arguments), LIMIT)

    async def test_auto_update_check_is_an_option(self):
        for value in (True, False, None):
            self.assertIsNotNone(await self.connect(auto_update_check=value))
        with self.assertRaises(TypeError):
            await self.connect(auto_update_check='yes')

    async def test_reauth_on_expiry_is_an_option(self):
        for value in (True, False, None):
            self.assertIsNotNone(await self.connect(reauth_on_expiry=value))
        with self.assertRaises(TypeError):
            await self.connect(reauth_on_expiry='yes')


class ConstantsTest(unittest.TestCase):
    def test_notify_bits_have_the_values_of_go(self):
        self.assertEqual(
            {name: getattr(tailscale, name) for name in dir(tailscale) if name.startswith('NOTIFY_')},
            {
                'NOTIFY_INITIAL_STATE': 1 << 1,
                'NOTIFY_INITIAL_NETMAP': 1 << 3,
                'NOTIFY_PEER_CHANGES': 1 << 12,
                'NOTIFY_PEER_PATCHES': 1 << 15,
                'NOTIFY_PEER_WIREGUARD_STATE': 1 << 18,
            },
        )


if __name__ == '__main__':
    unittest.main()
