import unittest
from unittest.mock import patch
import cloud_probe as c
from public_pool import shortlist, collect


class Ranking(unittest.TestCase):
    @patch.dict('os.environ', {'GITHUB_REPOSITORY':'wined11/edge-candidate-monitor','GH_TOKEN':'mock'})
    @patch('cloud_probe.publish')
    @patch('cloud_probe.read_list')
    @patch('cloud_probe.get_url')
    def test_pages_readback(self, get, read, publish):
        addresses = [f'104.17.1.{i}:443' for i in range(20)]
        settings = c.Settings('https://jiaohan-preferred-ip.pages.dev', 'test', '/')
        content = c.b64encode('\n'.join(addresses).encode()).decode()
        get.return_value = 200, c.json.dumps(dict(content=content))
        read.return_value = addresses
        c.sync_pages(settings)
        read.return_value = addresses[::-1]
        self.assertRaises(ValueError, c.sync_pages, settings)
        publish.assert_not_called()

    def test_invalid_sources(self):
        pool = collect(lambda url: (200, b'127.0.0.1\n8.8.8.8\n104.17.2.2\n104.17.2.2\n'),
                       'dummy', c.valid_endpoint)
        self.assertEqual(pool.count('104.17.2.2:443'), 1)
        self.assertNotIn('127.0.0.1:443',pool)
        self.assertNotIn('8.8.8.8:443',pool)

    def test_limit(self):
        pool = list(range(40))
        self.assertEqual(shortlist(None, pool, lambda _, i: i+1), pool[:20])

    def test_stability(self):
        samples = {1:iter([None,1,1]), 2:iter([50,50,50]), 3:iter([None,None,8])}
        self.assertEqual(shortlist(None, samples, lambda _,i:next(samples[i])),[2,1])

    @patch('cloud_probe.get_url')
    def test_keep_previous(self, call):
        c.save_public_list(['104.17.1.1:443'] * 17)
        c.save_public_list(['104.17.1.1:443'])
        call.assert_not_called()

    @patch('cloud_probe.get_url')
    def test_expanded_read(self, call):
        pool = [f'104.17.1.{n}:443' for n in range(20)]
        call.return_value = 200, '\n'.join(pool).encode()
        self.assertEqual(c.read_list(c.Settings('https://example.org','test','/')),pool)
