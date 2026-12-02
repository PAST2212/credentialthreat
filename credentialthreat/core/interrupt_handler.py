import asyncio
from collections import deque
from contextlib import ExitStack, contextmanager
import logging
import multiprocessing as mp
from multiprocessing.pool import Pool
import signal
from credentialthreat.core import findings


logger = logging.getLogger(__name__)


class AsyncCancellationManager:
    def __init__(self):
        self._tasks: set[asyncio.Future] = set()
        self.cancelled = False

    def add_task(self, task: asyncio.Future) -> None:
        self._tasks.add(task)
        if self.cancelled:
            task.cancel()

    def remove_task(self, task: asyncio.Future) -> None:
        self._tasks.discard(task)

    async def gather(self, requests):
        batch = asyncio.gather(*requests, return_exceptions=True)
        self.add_task(batch)
        try:
            return await batch
        finally:
            self.remove_task(batch)

    async def run_window(self, items, handle, window: int) -> list:
        """Await handle(item) for every item with at most `window` running; results keep input order.

        A free slot takes the next item at once, so one slow item does not hold back the others.
        After cancel_all no further item starts. A failing item yields its exception as result.
        """
        items = list(items)
        results: list = [None] * len(items)
        pending = iter(enumerate(items))

        async def slot():
            for index, item in pending:
                if self.cancelled:
                    return
                try:
                    results[index] = await handle(item)
                except Exception as exc:
                    results[index] = exc

        await self.gather([slot() for _ in range(min(max(1, window), len(items)))])
        return results

    async def cancel_all(self) -> None:
        self.cancelled = True
        active = tuple(self._tasks)
        for task in active:
            task.cancel()
        if active:
            await asyncio.gather(*active, return_exceptions=True)
            self._tasks.difference_update(active)


class ScanInterrupted(SystemExit):
    """Unwind asyncio tasks even in stages that handle KeyboardInterrupt locally."""


class WorkerDied(RuntimeError):
    """A worker process ended before it returned its chunk."""


class GracefulKiller:
    def __init__(self):
        self.pending_signal = None
        self._in_pool = False

    @contextmanager
    def handle_signals(self):
        with ExitStack() as restore:
            for sig in (signal.SIGINT, signal.SIGTERM):
                previous = signal.signal(sig, self._exit_gracefully)
                restore.callback(signal.signal, sig, previous)
            yield self

    def _exit_gracefully(self, signum: int, frame) -> None:
        if self.pending_signal is None:
            self.pending_signal = signal.Signals(signum)
            if not self._in_pool:
                raise ScanInterrupted(self.pending_signal.name)

    @contextmanager
    def defer_pool_signals(self):
        """Keep pool creation and teardown intact when a signal arrives."""
        self._in_pool = True
        try:
            yield
        finally:
            self._in_pool = False
        self.check_interrupt()

    def check_interrupt(self):
        if self.pending_signal is not None:
            raise ScanInterrupted(self.pending_signal.name)

    def pool_results(self, pool, worker, chunks):
        """The chunks' results in order. Raises WorkerDied when a worker process ends on its own: the pool replaces
        the process but not the chunk it was working on, so waiting for that result would never end."""
        processes = mp.active_children()
        pending = deque()
        for chunk in chunks:
            self.check_interrupt()
            pending.append(pool.apply_async(worker, (chunk,)))
        while pending:
            result = pending.popleft()
            while not result.ready():
                self.check_interrupt()
                result.wait(0.1)
                died = [process.exitcode for process in processes if process.exitcode is not None]
                if died:
                    result.wait(1)  # the worker may have returned this result before it ended
                    if not result.ready():
                        logger.error("A worker process ended unexpectedly (exit code %s)", died[0])
                        raise WorkerDied
            self.check_interrupt()
            yield result.get()


def init_worker(findings_folder=None):
    """Route interrupts through the parent and let the pool terminate workers."""
    findings.share(findings_folder)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


LOCK_TIMEOUT = 5.0  # seconds


class WorkerPool(Pool):
    @staticmethod
    def _help_stuff_finish(inqueue, task_handler, size):
        """As in Pool, which waits without a limit for the job queue's lock. A worker that was killed while it waited
        for a job holds that lock forever; live workers release it within moments of the end of the pool."""
        inqueue._rlock.acquire(timeout=LOCK_TIMEOUT)
        while task_handler.is_alive() and inqueue._reader.poll():
            inqueue._reader.recv()


def create_pool(processes: int) -> Pool:
    """The pool context terminates unfinished jobs on exit."""
    return WorkerPool(processes=processes, initializer=init_worker, initargs=(findings.folder(),), context=mp.get_context())
