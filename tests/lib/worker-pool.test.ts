import { assertEquals } from '@std/assert'
import { WorkerPool } from '../../src/lib/worker-pool.ts'

Deno.test('WorkerPool - basic functionality', async () => {
  // Test with a simple worker that doubles numbers
  const workerCode = `
    self.onmessage = (e) => {
      const data = e.data
      self.postMessage(data * 2)
    }
  `

  const blob = new Blob([workerCode], { type: 'application/javascript' })
  const workerUrl = URL.createObjectURL(blob)

  try {
    const pool = new WorkerPool(workerUrl, 2)

    // Test single task
    const result = await pool.addTask(5)
    assertEquals(result, 10)

    // Test multiple concurrent tasks
    const results = await Promise.all([pool.addTask(3), pool.addTask(7), pool.addTask(2)])

    assertEquals(results, [6, 14, 4])

    // Reused workers keep serving subsequent tasks
    assertEquals(await pool.addTask(11), 22)
    pool.close()
  } finally {
    URL.revokeObjectURL(workerUrl)
  }
})

Deno.test('WorkerPool - reuses an idle worker across sequential tasks', async () => {
  const workerCode = `
    const instanceId = Math.random()
    self.onmessage = (e) => self.postMessage({ id: instanceId, data: e.data * 2 })
  `
  const blob = new Blob([workerCode], { type: 'application/javascript' })
  const workerUrl = URL.createObjectURL(blob)
  const pool = new WorkerPool(workerUrl, 1, { idleTimeoutMs: 5_000 })
  try {
    const first = await pool.addTask(2)
    const second = await pool.addTask(3)
    assertEquals(first.data, 4)
    assertEquals(second.data, 6)
    assertEquals(first.id, second.id, 'sequential tasks should reuse the same worker')
  } finally {
    pool.close()
    URL.revokeObjectURL(workerUrl)
  }
})

Deno.test('WorkerPool - close rejects queued tasks', async () => {
  const workerCode = `self.onmessage = () => {}`
  const blob = new Blob([workerCode], { type: 'application/javascript' })
  const workerUrl = URL.createObjectURL(blob)
  const pool = new WorkerPool(workerUrl, 1)
  try {
    const task = pool.addTask(1)
    pool.close()
    let rejected = false
    try {
      await task
    } catch {
      rejected = true
    }
    assertEquals(rejected, true)
  } finally {
    URL.revokeObjectURL(workerUrl)
  }
})
