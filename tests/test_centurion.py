"""G HUB's Centurion transport (centurion.py) and the 0x0604 sidetone over it (headset.py)."""
import os
import sys
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import centurion  # noqa: E402
import headset  # noqa: E402
import hidpp  # noqa: E402

PRO_X2 = centurion.ENTRIES[0x0AF7]
G325 = centurion.ENTRIES[0x0B21]


# Linux hidraw report descriptor captured from a physical G735 (046d:0ad8).
G735_DESCRIPTOR = bytes.fromhex("""
05 0c 09 01 a1 01 85 01 09 e9 09 ea 09 e2 75 01
95 03 15 00 25 01 81 02 09 b6 09 cd 09 b5 81 02
75 1a 95 01 81 03 c0 06 03 ff 09 03 a1 01 09 28
a1 02 85 65 09 29 09 2a 09 2b 75 01 95 03 81 02
75 05 95 01 81 03 c0 c0 09 02 a1 01 09 1e a1 02
85 64 09 1f 75 04 25 0d 81 02 75 01 95 04 81 03
c0 c0 09 01 a1 01 09 0c a1 02 85 f2 09 0a 95 01
75 08 25 0f 81 02 09 0b 25 06 81 02 09 14 95 0c
26 ff 00 81 02 09 15 95 20 81 02 c0 09 0c a1 02
85 f2 09 0a 95 01 25 0f 91 02 09 0b 25 06 91 02
09 14 95 0c 26 ff 00 91 02 09 15 95 20 91 02 c0
09 0c a1 02 85 f2 09 0a 95 01 25 0f b1 02 09 0b
25 06 b1 02 09 14 95 0c 26 ff 00 b1 02 09 15 95
20 b1 02 c0 09 0c a1 02 85 f3 09 0a 95 01 25 0f
81 02 09 0b 25 06 81 02 09 14 95 0c 26 ff 00 81
02 09 15 96 00 01 81 02 c0 09 0c a1 02 85 f3 09
0a 95 01 25 0f 91 02 09 0b 25 06 91 02 09 14 95
0c 26 ff 00 91 02 09 15 96 00 01 91 02 c0 09 0c
a1 02 85 f3 09 0a 95 01 25 0f b1 02 09 0b 25 06
b1 02 09 14 95 0c 26 ff 00 b1 02 09 15 96 00 01
b1 02 c0 c0 06 00 ff 09 01 a1 01 09 0c a1 02 85
f0 09 50 95 01 b1 02 09 51 a1 02 05 0a 19 01 29
0c 95 0c b1 02 c0 c0 06 00 ff 09 0c a1 02 85 f1
09 52 a1 02 05 0a 19 01 2a 00 01 96 00 01 b1 02
c0 c0 06 00 ff 09 0c a1 02 85 f0 09 50 95 01 81
02 09 51 a1 02 05 0a 19 01 29 0c 95 0c 81 02 c0
06 00 ff 09 52 a1 02 05 0a 19 01 29 20 95 20 81
02 c0 c0 c0
""")


class FakeHeadset:
	"""A Centurion headset behind the transport: answers root (0x0604 at index 5, version 2) and
	0x0604 with one mic at level 20 of 41 steps."""

	def __init__(self, entry, report_id):
		self.entry, self.report_id = entry, report_id
		self.lock = None
		self.sent, self.queue, self.level = [], [], 20
		self.reader = centurion.Reassembler()

	def write(self, data):
		self.sent.append(bytes(data))
		_page, _usage, prefix, length_byte, packet = self.entry
		msg = self.reader.feed(centurion.unwrap(bytes(data), prefix, length_byte))
		if msg is None:
			return
		feature, func, params = msg[2], msg[3], msg[4:]
		if feature == 0:
			body = bytes([5, 0, 2]) if params[:2] == b'\x06\x04' else bytes([0, 0, 0])
		elif func >> 4 == 0:
			body = bytes([1, 0, 0xFF, self.level])
		elif func >> 4 == 1:
			self.level, body = params[2], b''
		else:
			body = bytes([0, 0, 41])
		reply = (bytes([0x11, 0xFF, feature, func]) + body).ljust(20, b"\0")
		for frag in centurion.fragments(reply, packet):
			self.queue.append(bytes([self.report_id]) + centurion.wrap(frag, prefix, length_byte)[1:])

	def read(self, _timeout):
		return self.queue.pop(0) if self.queue else None

	def close(self):
		pass


def device(entry, report_id=0x51):
	t = centurion.CenturionTransport.__new__(centurion.CenturionTransport)
	t.raw = FakeHeadset(entry, report_id)
	t.lock = __import__('threading').Lock()
	_page, _usage, t.prefix, t.length_byte, t.packet = entry
	t.report_id, t.reader = report_id, centurion.Reassembler()
	return hidpp.Device(t, hidpp.CORDED, (hidpp.VERY_LONG,)), t.raw


class CenturionTest(unittest.TestCase):
	def test_wire_format(self):
		msg = bytes([0x11, 0xFF, 0x05, 0x1A, 1, 2])
		frag = centurion.fragments(msg, 0x3D)
		self.assertEqual(frag, [bytes([0x11, 0xFF, 0, 0x05, 0x1A, 1, 2])])
		self.assertEqual(centurion.wrap(frag[0], b'\x23', True), bytes([0x11, 0x23, 5, 0, 0x05, 0x1A, 1, 2]))

	def test_fragments_and_reassembly(self):
		msg = bytes([0x12, 0xFF]) + bytes(range(150))
		frags = centurion.fragments(msg, 0x3D)
		self.assertEqual([f[2] for f in frags], [1, 3, 4])               # seq << 1 | more
		self.assertTrue(all(len(f) <= 0x3D + 2 for f in frags))
		r = centurion.Reassembler()
		out = [r.feed(f) for f in frags]
		self.assertEqual(out[:2], [None, None])
		self.assertEqual(out[2], msg)

	def test_lost_fragment_is_dropped(self):
		frags = centurion.fragments(bytes([0x12, 0xFF]) + bytes(150), 0x3D)
		r = centurion.Reassembler()
		self.assertIsNone(r.feed(frags[0]))
		self.assertIsNone(r.feed(frags[2]))                               # seq 2 without seq 1

	def test_unwrap_truncates_to_the_length(self):
		self.assertEqual(centurion.unwrap(bytes([0x51, 0x23, 3, 0, 5, 6, 9, 9]), b'\x23', True),
		                 bytes([0x12, 0xFF, 0, 5, 6]))

	def test_sidetone_over_the_transport(self):
		for entry in (PRO_X2, G325):
			dev, fake = device(entry)
			self.assertEqual(headset.sidetone(dev), 50)                   # 20 of 0..40
			headset.set_sidetone(dev, 75)
			self.assertEqual(fake.level, 30)
			self.assertTrue(all(p[0] == 0x51 for p in fake.sent))           # the collection's report id
			if entry[2]:
				self.assertTrue(all(p[1:1 + len(entry[2])] == entry[2] for p in fake.sent))

	def test_mic_mute_and_gain(self):
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				answers = {(0x0601, 0): b'\x01', (0x0611, 0): b'\x00\x40', (0x0611, 1): b'\x20'}
				return answers.get((feature, fn), b'').ljust(16, b'\0')
		dev = Dev()
		self.assertTrue(headset.centurion_mic_muted(dev))
		headset.set_centurion_mic_muted(dev, False)
		self.assertEqual(headset.centurion_mic_gain(dev), (0x20, 0, 0x40))
		headset.set_centurion_mic_gain(dev, 99)
		self.assertIn((0x0601, 1, b'\x00'), calls)
		self.assertEqual(calls[-1], (0x0611, 2, b'\x40'))                 # clamped to the headset's max

	def test_anc(self):
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				return {(0x0605, 0): b'\x02', (0x0605, 2): b'\x13\x01'}.get((feature, fn), b'').ljust(16, b'\0')
		dev = Dev()
		self.assertEqual(headset.ANC_MODES[headset.anc_mode(dev)], 'Transparency')
		self.assertEqual(headset.anc_button(dev), ([0, 1, 4], 1))
		headset.set_anc_button(dev, [1, 2], 0)
		self.assertEqual(calls[-1], (0x0605, 3, b'\x06\x00'))

	def test_headset_switches(self):
		calls = []

		class Dev:
			def has(self, feature):
				return feature in (0x060E, 0x0639, 0x0602)

			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				return {(0x060E, 0): b'\x01', (0x060E, 2): b'\x02', (0x0639, 0): b'\x00',
				        (0x0602, 0): b'\x01'}.get((feature, fn), b'').ljust(16, b'\0')
		dev = Dev()
		self.assertEqual(headset.switches(dev), {0x060E: True, 0x0639: False, 0x0602: True, 'ai_level': 2})
		headset.set_switch(dev, 0x0639, True)
		headset.set_ai_nr_level(dev, 9)
		self.assertEqual(calls[-2:], [(0x0639, 1, b'\x01'), (0x060E, 3, b'\x03')])

	def test_mic_select(self):
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				return {(0x063B, 0): b'\x02\x00\x01', (0x063B, 1): b'\x01'}.get((feature, fn), b'').ljust(16, b'\0')
		self.assertEqual(headset.mics(Dev()), (['Headset mic (wireless)', 'USB mic'], 1))
		headset.set_mic(Dev(), 0)
		self.assertEqual(calls[-1], (0x063B, 2, b'\x00'))

	def test_aux_and_usb_ports(self):
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				answers = {(0x063C, 0): b'\x01', (0x063A, 0): b'\x02', (0x063A, 1, b'\x00'): b'\x00',
				           (0x063A, 1, b'\x01'): b'\x01'}
				return answers.get((feature, fn, bytes(params)), answers.get((feature, fn), b'')).ljust(16, b'\0')
		dev = Dev()
		self.assertEqual(headset.aux_mode(dev), 1)
		self.assertEqual(headset.usb_ports(dev), [(0, 0), (1, 1)])
		headset.set_usb_port(dev, 1, 0)
		self.assertEqual(calls[-1], (0x063A, 2, b'\x01\x00'))

	def test_descriptor_collection(self):
		desc = bytes([0x06, 0xA0, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x51, 0xC0])
		self.assertEqual(centurion._collection(desc), (0xFFA0, 1, 0x51))

	def test_g735_descriptor_discovery(self):
		self.assertEqual(len(G735_DESCRIPTOR), 0x1B4)
		self.assertEqual(centurion._collection(G735_DESCRIPTOR), (0x0C, 1, 1))
		self.assertEqual(centurion._collection(G735_DESCRIPTOR, (0xFF03, 1)), (0xFF03, 1, 0xF2))
		self.assertEqual(centurion._collection(G735_DESCRIPTOR, (0xFF03, 3)), (0xFF03, 3, 0x65))
		self.assertEqual(centurion._collection(G735_DESCRIPTOR, (0xFFA0, 1)), (None, None, 0))

	def test_find_g735_on_usb_port(self):
		with tempfile.TemporaryDirectory() as tmp:
			root = Path(tmp)
			hidraw = root / 'hidraw'
			port = '1-3.1.3'
			for name, usb_port in (('hidraw1', '1-3.1.2'), ('hidraw2', port)):
				device = root / (usb_port + ':1.0') / '0003:046D:0AD8.0158'
				device.mkdir(parents=True)
				(device / 'report_descriptor').write_bytes(G735_DESCRIPTOR)
				(hidraw / name).mkdir(parents=True)
				(hidraw / name / 'device').symlink_to(device)
			with patch.object(centurion, 'SYS_HIDRAW', str(hidraw)):
				self.assertEqual(centurion.find(port, 0x0AD8), ('/dev/hidraw2', 0xF2))
				self.assertIsNone(centurion.find(port, 0x0AF7))
				self.assertIsNone(centurion.find('1-3.1.4', 0x0AD8))

	def test_matching_collection_does_not_borrow_report_id(self):
		desc = bytes.fromhex('06 a0 ff 09 01 a1 01 c0 09 02 a1 01 85 51 c0')
		self.assertEqual(centurion._collection(desc, (0xFFA0, 1)), (0xFFA0, 1, 0))
		self.assertEqual(centurion._collection(desc, (0xFFA0, 2)), (0xFFA0, 2, 0x51))


if __name__ == '__main__':
	unittest.main()


class ToneSetTest(unittest.TestCase):
	def test_tone_sets(self):
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				return {2: bytes([2, 0, 0, 0, 2]), 4: bytes([0, 2])}.get(fn, b'').ljust(16, b'\0')
		dev = Dev()
		self.assertEqual(headset.tone_sets(dev), ([0, 2], 2))
		headset.set_tone_set(dev, 1)
		self.assertEqual(calls[-1], (0x060B, 5, bytes([0, 1])))

	def test_mix(self):
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				return {0: bytes([7]), 2: bytes([20, 0, 2])}.get(fn, b'').ljust(16, b'\0')
		dev = Dev()
		self.assertEqual(headset.mix(dev), (7, 20, 'Bluetooth 1', 'Lightspeed 1'))
		headset.set_mix_balance(dev, 10)
		self.assertEqual(calls[-1], (0x0609, 1, bytes([10])))

	def test_no_tone_sets(self):
		class Dev:
			def call(self, feature, fn, params=b''):
				raise hidpp.HidppError('unsupported')
		self.assertIsNone(headset.tone_sets(Dev()))


class HostModeTest(unittest.TestCase):
	def test_host_mode_frames(self):
		import perkey
		calls = []

		class Dev:
			def call(self, feature, fn, params=b''):
				calls.append((feature, fn, bytes(params)))
				return bytes(16)
		colors = {f'PERKEY_COSMETIC:{i}': [10, 20, 30] for i in range(1, 6)}
		colors['PERKEY_COSMETIC:9'] = [1, 2, 3]
		self.assertEqual(perkey.apply_host_mode(Dev(), colors), 1)
		self.assertEqual(calls[0], (0x0620, 5, bytes([10, 20, 30, 5, 1, 2, 3, 4, 5])))
		self.assertEqual(calls[1], (0x0620, 4, bytes([1, 9, 9, 1, 2, 3])))
		self.assertEqual(calls[2], (0x0620, 6, bytes(4)))
