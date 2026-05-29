const corsHeaders = {
	'Access-Control-Allow-Origin': '*',
	'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
	'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function json(data: unknown, status = 200) {
	return new Response(JSON.stringify(data), {
		status,
		headers: { ...corsHeaders, 'Content-Type': 'application/json' },
	});
}

function unauthorized() {
	return json({ error: 'Unauthorized' }, 401);
}

function isHostAuthorized(request: Request, env: Env): boolean {
	const auth = request.headers.get('Authorization');
	return auth === `Bearer ${env.HOST_API_KEY}`;
}

function generateCode(): string {
	return Math.random().toString(36).substring(2, 8).toUpperCase();
}

function generateId(): string {
	return crypto.randomUUID();
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		// Handle CORS preflight
		if (request.method === 'OPTIONS') {
			return new Response(null, { headers: corsHeaders });
		}

		const url = new URL(request.url);
		const path = url.pathname;

		// ── POST /api/create-room ─────────────────────────────────────────────
		// Host only. Creates a new room and returns the join code.
		if (path === '/api/create-room' && request.method === 'POST') {
			if (!isHostAuthorized(request, env)) return unauthorized();

			const id = generateId();
			const join_code = generateCode();

			await env.DB.prepare(
				'INSERT INTO rooms (id, join_code, status) VALUES (?, ?, ?)'
			)
				.bind(id, join_code, 'closed')
				.run();

			return json({ room_id: id, join_code });
		}

		// ── POST /api/open-buzzer ─────────────────────────────────────────────
		// Host only. Opens the buzzer for a room and clears previous answers.
		if (path === '/api/open-buzzer' && request.method === 'POST') {
			if (!isHostAuthorized(request, env)) return unauthorized();

			const { join_code } = (await request.json()) as { join_code: string };
			if (!join_code) return json({ error: 'join_code required' }, 400);

			const room = await env.DB.prepare(
				'SELECT id FROM rooms WHERE join_code = ?'
			)
				.bind(join_code.toUpperCase())
				.first<{ id: string; status: string }>();

			if (!room) return json({ error: 'Room not found' }, 404);
			if (room.status === 'ended') return json({ error: 'Room has ended' }, 410);

			// Clear old answers and open the buzzer
			await env.DB.prepare('DELETE FROM answers WHERE room_id = ?')
				.bind(room.id)
				.run();

			await env.DB.prepare('UPDATE rooms SET status = ? WHERE id = ?')
				.bind('open', room.id)
				.run();

			await env.DB.prepare('UPDATE rooms SET status = ?, last_activity_at = CURRENT_TIMESTAMP WHERE id = ?')
				.bind('open', room.id)
				.run();

			return json({ success: true });
		}

		// ── POST /api/close-buzzer ────────────────────────────────────────────
		// Host only. Closes the buzzer (no more answers accepted).
		if (path === '/api/close-buzzer' && request.method === 'POST') {
			if (!isHostAuthorized(request, env)) return unauthorized();

			const { join_code } = (await request.json()) as { join_code: string };
			if (!join_code) return json({ error: 'join_code required' }, 400);

			const room = await env.DB.prepare(
				'SELECT id FROM rooms WHERE join_code = ?'
			)
				.bind(join_code.toUpperCase())
				.first<{ id: string }>();

			if (!room) return json({ error: 'Room not found' }, 404);

			await env.DB.prepare('UPDATE rooms SET status = ? WHERE id = ?')
				.bind('closed', room.id)
				.run();

			await env.DB.prepare('UPDATE rooms SET status = ?, last_activity_at = CURRENT_TIMESTAMP WHERE id = ?')
				.bind('closed', room.id)
				.run();

			return json({ success: true });
		}

		// ── POST /api/submit-answer ───────────────────────────────────────────
		// Player. Submits an answer. Rejected if buzzer is closed or player
		// has already answered this round.
		if (path === '/api/submit-answer' && request.method === 'POST') {
			const { join_code, player_name, answer } = (await request.json()) as {
				join_code: string;
				player_name: string;
				answer: string;
			};

			if (!join_code || !player_name || !answer) {
				return json({ error: 'join_code, player_name, and answer required' }, 400);
			}

			// Basic sanitization
			const safeName = player_name.trim().substring(0, 32);
			const safeAnswer = answer.trim().substring(0, 200);

			if (!safeName || !safeAnswer) {
				return json({ error: 'Invalid input' }, 400);
			}

			const room = await env.DB.prepare(
				'SELECT id, status FROM rooms WHERE join_code = ?'
			)
				.bind(join_code.toUpperCase())
				.first<{ id: string; status: string }>();

			if (!room) return json({ error: 'Room not found' }, 404);
			if (room.status === 'ended') return json({ error: 'Room has ended' }, 410);
			if (room.status !== 'open') return json({ error: 'Buzzer is closed' }, 403);

			// Prevent duplicate submissions from same player this round
			const existing = await env.DB.prepare(
				'SELECT id FROM answers WHERE room_id = ? AND player_name = ?'
			)
				.bind(room.id, safeName)
				.first();

			if (existing) return json({ error: 'Already submitted' }, 409);

			// Spam guard: cap at 100 answers per round
			const count = await env.DB.prepare(
				'SELECT COUNT(*) as c FROM answers WHERE room_id = ?'
			)
				.bind(room.id)
				.first<{ c: number }>();

			if (count && count.c >= 100) {
				return json({ error: 'Room is full' }, 429);
			}

			await env.DB.prepare(
				'INSERT INTO answers (id, room_id, player_name, answer) VALUES (?, ?, ?, ?)'
			)
				.bind(generateId(), room.id, safeName, safeAnswer)
				.run();

			await env.DB.prepare('UPDATE rooms SET last_activity_at = CURRENT_TIMESTAMP WHERE id = ?')
				.bind(room.id)
				.run();

			return json({ success: true });
		}

		// ── GET /api/room-state ───────────────────────────────────────────────
		// Everyone. Returns buzzer status + answers ordered by submission time.
		// Host sees all answers; players just see status + answer count.
		if (path === '/api/room-state' && request.method === 'GET') {

			const join_code = url.searchParams.get('join_code');
			if (!join_code) return json({ error: 'join_code required' }, 400);

			let room = await env.DB.prepare(
				'SELECT id, status FROM rooms WHERE join_code = ?'
			)
				.bind(join_code.toUpperCase())
				.first<{ id: string; status: string }>();

			if (!room) return json({ error: 'Room not found' }, 404);

			// Auto-close if inactive for 5 minutes regardless of buzzer state
			await env.DB.prepare(`
				UPDATE rooms SET status = 'ended'
				WHERE id = ?
				AND status != 'ended'
				AND last_activity_at < datetime('now', '-5 minutes')
			`).bind(room.id).run();

			// Re-fetch after potential auto-close
			room = await env.DB.prepare(
				'SELECT id, status FROM rooms WHERE join_code = ?'
			)
				.bind(join_code.toUpperCase())
				.first<{ id: string; status: string }>();

			if (!room) {
				return json({ error: 'Room not found' }, 404);
			}

			if (room.status === 'ended') {
				return json({ error: 'Room has ended' }, 410);
			}

			const isHost = isHostAuthorized(request, env);

			const answers = await env.DB.prepare(
				'SELECT player_name, answer, submitted_at FROM answers WHERE room_id = ? ORDER BY submitted_at ASC'
			)
				.bind(room.id)
				.all<{ player_name: string; answer: string; submitted_at: string }>();

			if (isHost) {
				return json({
					status: room.status,
					answers: answers.results,
				});
			} else {
				// Players only see the status and how many have answered
				return json({
					status: room.status,
					answer_count: answers.results.length,
				});
			}
		}

		return json({ error: 'Not found' }, 404);
	},
} satisfies ExportedHandler<Env>;