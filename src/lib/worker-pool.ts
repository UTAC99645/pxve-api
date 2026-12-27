const configuredQueueMax = Number(Deno.env.get('WORKER_QUEUE_MAX'))
const WORKER_QUEUE_MAX =
  Number.isFinite(configuredQueueMax) && configuredQueueMax > 0 ? Math.floor(configuredQueueMax) : 50
const WORKER_TIMEOUT = 60_000

const readPositiveInt = (name: string, fallback: number): number => {
  const parsed = Number(Deno.env.get(name))
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback
}

const DEFAULT_IDLE_TIMEOUT_MS = readPositiveInt('WORKER_IDLE_TIMEOUT_MS', 60_000)
const DEFAULT_MAX_TASKS_PER_WORKER = readPositiveInt('WORKER_MAX_TASKS', 1000)

interface Task {
  data: any
  resolve: (value: any) => void
  reject: (reason?: any) => void
}

interface WorkerSlot {
  worker: Worker
  tasksDone: number
  task: Task | null
  timeoutId?: ReturnType<typeof setTimeout>
  idleTimerId?: ReturnType<typeof setTimeout>
}

export interface WorkerPoolOptions {
  /** How long an idle worker is kept alive for reuse (ms). Default 60s. */
  idleTimeoutMs?: number
  /** Recycle a worker after this many tasks (bounds native memory leaks). Default 1000. */
  maxTasksPerWorker?: number
  /** Per-task timeout (ms). Default 60s. */
  taskTimeoutMs?: number
}

export class WorkerPool {
  private taskQueue: Task[] = []
  private readonly slots = new Set<WorkerSlot>()
  private readonly idleSlots: WorkerSlot[] = []
  private readonly idleTimeoutMs: number
  private readonly maxTasksPerWorker: number
  private readonly taskTimeoutMs: number
  private closed = false

  constructor(
    private readonly workerUrl: string,
    private readonly maxWorkers = 10,
    options: WorkerPoolOptions = {}
  ) {
    if (!Number.isInteger(maxWorkers) || maxWorkers <= 0) {
      throw new Error('maxWorkers must be a positive integer')
    }
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS
    this.maxTasksPerWorker = options.maxTasksPerWorker ?? DEFAULT_MAX_TASKS_PER_WORKER
    this.taskTimeoutMs = options.taskTimeoutMs ?? WORKER_TIMEOUT
  }

  private createSlot(): WorkerSlot {
    const worker = new Worker(this.workerUrl, { type: 'module' })
    const slot: WorkerSlot = { worker, tasksDone: 0, task: null }
    this.slots.add(slot)

    worker.onmessage = (e: MessageEvent) => this.onResult(slot, e.data)
    worker.onerror = (e: ErrorEvent) => {
      this.onFailure(slot, new Error(e.message || 'Worker execution failed'))
    }
    worker.onmessageerror = () => {
      this.onFailure(slot, new Error('Worker message error'))
    }
    return slot
  }

  private acquireSlot(): WorkerSlot | null {
    const idle = this.idleSlots.pop()
    if (idle) {
      if (idle.idleTimerId !== undefined) {
        clearTimeout(idle.idleTimerId)
        idle.idleTimerId = undefined
      }
      return idle
    }
    if (this.slots.size < this.maxWorkers) {
      return this.createSlot()
    }
    return null
  }

  private processTasks() {
    if (this.closed) return
    while (this.taskQueue.length > 0) {
      const slot = this.acquireSlot()
      if (!slot) return
      const task = this.taskQueue.shift()!
      this.dispatch(slot, task)
    }
  }

  private dispatch(slot: WorkerSlot, task: Task) {
    slot.task = task
    slot.tasksDone++
    const timeoutId = setTimeout(() => {
      if (slot.task !== task) return
      this.retire(slot)
      task.reject(new Error('Worker task timeout'))
      this.processTasks()
    }, this.taskTimeoutMs)
    if (typeof Deno.unrefTimer === 'function') Deno.unrefTimer(timeoutId as unknown as number)
    slot.timeoutId = timeoutId

    try {
      slot.worker.postMessage(task.data)
    } catch (e) {
      this.clearTaskTimer(slot)
      slot.task = null
      this.retire(slot)
      task.reject(e)
      this.processTasks()
    }
  }

  private clearTaskTimer(slot: WorkerSlot) {
    if (slot.timeoutId !== undefined) {
      clearTimeout(slot.timeoutId)
      slot.timeoutId = undefined
    }
  }

  private retire(slot: WorkerSlot) {
    this.clearTaskTimer(slot)
    if (slot.idleTimerId !== undefined) {
      clearTimeout(slot.idleTimerId)
      slot.idleTimerId = undefined
    }
    const idleIndex = this.idleSlots.indexOf(slot)
    if (idleIndex !== -1) this.idleSlots.splice(idleIndex, 1)
    this.slots.delete(slot)
    try {
      slot.worker.onmessage = null
      slot.worker.onerror = null
      slot.worker.onmessageerror = null
      slot.worker.terminate()
    } catch {
      // already terminated
    }
    slot.task = null
  }

  private release(slot: WorkerSlot) {
    if (this.closed) {
      this.retire(slot)
      return
    }
    if (this.idleTimeoutMs <= 0) {
      this.retire(slot)
      return
    }
    this.idleSlots.push(slot)
    const idleTimerId = setTimeout(() => {
      if (this.idleSlots.includes(slot)) this.retire(slot)
    }, this.idleTimeoutMs)
    if (typeof Deno.unrefTimer === 'function') Deno.unrefTimer(idleTimerId as unknown as number)
    slot.idleTimerId = idleTimerId
  }

  private onResult(slot: WorkerSlot, data: any) {
    const task = slot.task
    if (!task) return
    this.clearTaskTimer(slot)
    slot.task = null
    if (slot.tasksDone >= this.maxTasksPerWorker) {
      this.retire(slot)
    } else {
      this.release(slot)
    }
    task.resolve(data)
    this.processTasks()
  }

  private onFailure(slot: WorkerSlot, error: Error) {
    const task = slot.task
    this.retire(slot)
    if (task) task.reject(error)
    this.processTasks()
  }

  addTask(data: any): Promise<any> {
    if (this.closed) {
      return Promise.reject(new Error('Worker pool is closed'))
    }
    return new Promise<any>((resolve, reject) => {
      if (this.taskQueue.length >= WORKER_QUEUE_MAX) {
        reject(new Error('Worker queue full'))
        return
      }

      this.taskQueue.push({ data, resolve, reject })
      this.processTasks()
    })
  }

  /** Terminate all workers and reject queued tasks. Useful for graceful shutdown/tests. */
  close(reason = 'Worker pool closed') {
    if (this.closed) return
    this.closed = true
    const queued = this.taskQueue.splice(0)
    for (const task of queued) task.reject(new Error(reason))
    for (const slot of [...this.slots]) {
      const task = slot.task
      this.retire(slot)
      if (task) task.reject(new Error(reason))
    }
  }
}
