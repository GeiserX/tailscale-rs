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

    async def test_invalid_route_is_refused(self):
        with self.assertRaises(ValueError):
            await tailscale.connect(control_server_url=self.control_url, advertise_routes=['no route'])


if __name__ == '__main__':
    unittest.main()
