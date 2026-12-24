"""
Checks the installed package without a tailnet. Run it with `python -m unittest discover ts_python/tests`
after installing the package.
"""

import os
import socket
import tempfile
import unittest

os.environ.setdefault('TS_RS_EXPERIMENT', 'this_is_unstable_software')

import tailscale


class KeystateTest(unittest.TestCase):
    def test_new_keys_differ_and_repr_hides_them(self):
        first, second = tailscale.Keystate(), tailscale.Keystate()

        self.assertEqual(len(first.node), 32)
        self.assertNotEqual(first.node, second.node)
        self.assertNotIn(bytes(first.node).hex(), repr(first))


class DeviceTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # A control server that accepts connections and never answers them.
        control = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(control.close)
        self.control_url = f'http://127.0.0.1:{control.getsockname()[1]}'

    async def test_offline_device(self):
        with tempfile.TemporaryDirectory() as directory:
            key_file = os.path.join(directory, 'keys.json')
            device = await tailscale.connect(key_file, control_server_url=self.control_url)

            self.assertTrue(os.path.exists(key_file))
            self.assertIn('# TYPE ', device.metrics())

            listener = await device.tcp_listen(('0.0.0.0', 8080))
            address, port = listener.local_addr()
            self.assertEqual((str(address), port), ('0.0.0.0', 8080))

    async def test_peerapi_port_is_an_option(self):
        for port in (None, 0, 41641):
            await tailscale.connect(control_server_url=self.control_url, peerapi_port=port)
        with self.assertRaises(OverflowError):
            await tailscale.connect(control_server_url=self.control_url, peerapi_port=65536)

    async def test_listeners_take_only_the_target_accept(self):
        device = await tailscale.connect(control_server_url=self.control_url)
        serve_config = {'name': 'a.b.ts.net', 'port': 443, 'target': {'proxy': '127.0.0.1:80'}}

        for listen in (device.listen_tls, device.listen_funnel):
            with self.assertRaisesRegex(ValueError, 'only supports target "accept"'):
                await listen(serve_config)

    async def test_certificates_need_the_acme_feature(self):
        # The package is built without the feature.
        device = await tailscale.connect(control_server_url=self.control_url)
        serve_config = {'name': 'a.b.ts.net', 'port': 443, 'target': 'accept'}

        for call in (device.get_certificate('a.b.ts.net'), device.listen_tls(serve_config)):
            with self.assertRaisesRegex(ValueError, 'requires the acme feature'):
                await call

    async def test_invalid_route_is_refused(self):
        with self.assertRaises(ValueError):
            await tailscale.connect(control_server_url=self.control_url, advertise_routes=['no route'])


if __name__ == '__main__':
    unittest.main()
