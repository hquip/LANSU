router.get('/server/:id', handler);
axios.post('/catalog', { enabled: true }, { baseURL: 'https://catalog.example.test/api', params: { page: 2 } });
axios({ method: 'delete', url: '/catalog/:id' });
fetch('/status?detail=yes');
fetch('/settings', { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: { enabled: false } });
fetch('/not-inventoried', { method: unknown });
const routes = [{ path: '/panel', component: Panel, children: [{ path: 'item/:itemID', component: Item }] }];
// fetch('/invented-comment-route');
const notACall = "fetch('/invented-string-route')";
fetch('/status?detail=no'); // Duplicate declaration, different example.
