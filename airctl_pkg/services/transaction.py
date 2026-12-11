"""事务边界（L3，Phase 16 R-08，精修行 9）。

Spring @Transactional 的最小版（声明式事务边界）：用例入口打上
@transactional，方法体只写正常流程；进入时记事务开始，成功时
commit（丢弃补偿），失败时按注册的补偿动作倒序回滚。业务代码
不知道事务存在，只在“某一步成功后、后续步骤可能失败”的地方
调 tx.compensate() 登记一个补偿动作。

语义：
- 嵌套默认 REQUIRED：已在事务里时加入外层事务，不另开备份点；
  显式 requires_new=True 才另开一个独立事务（本期没有用例需要，
  只留接口）。
- 补偿动作是无参闭包（调用时才执行），倒序、逐个执行；某个补偿
  失败不中断其余补偿，最后把原始错误 + 全部补偿失败一起报出来
  （TransactionRollbackError），不静默吞掉一半。
- 补偿本身必须是幂等的（回滚可能被重试；重复执行同一补偿不
  能把状态搞得更糟）。
- 本模块不知道任何具体业务：补偿是什么由用例登记，这里只管
  顺序与失败处理。
"""
import contextvars
from functools import wraps

from ..domain.errors import AirctlError

_TX_STACK = contextvars.ContextVar("airctl_tx_stack", default=())


class TransactionRollbackError(AirctlError):
    """事务回滚失败：原始错误 + 补偿失败列表。

    回滚本身失败时抛出（原始错误是 __cause__）；回滚成功时只抛
    原始错误，不抛这个。
    """

    def __init__(self, original, compensation_errors):
        self.original = original
        self.compensation_errors = list(compensation_errors)
        detail = "; ".join(
            f"{desc}：{exc}" for desc, exc in self.compensation_errors)
        super().__init__(
            f"操作失败，且回滚未完全成功（原始错误：{original}；"
            f"补偿失败：{detail}）。请人工核查后处理。")


class Transaction:
    """一次事务：补偿注册表 + 提交/回滚。"""

    def __init__(self, name):
        self.name = name
        self._compensations = []  # [(description, callable)]，按登记顺序

    def compensate(self, fn, description=""):
        """登记一个补偿动作（失败时倒序执行）。fn 必须是无参可调用对象。"""
        if not callable(fn):
            raise ValueError("补偿动作必须是可调用对象。")
        self._compensations.append((description or fn.__name__, fn))

    @property
    def compensations(self):
        return tuple(self._compensations)

    def rollback(self):
        """倒序执行全部补偿，返回 [(description, exc)]（失败的那些）。"""
        errors = []
        for description, fn in reversed(self._compensations):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 — 补偿失败要收集，不中断
                errors.append((description, exc))
        return errors

    def __enter__(self):
        token = _TX_STACK.set(_TX_STACK.get() + (self,))
        self._token = token
        return self

    def __exit__(self, exc_type, exc, tb):
        _TX_STACK.reset(self._token)
        if exc is None:
            return False
        errors = self.rollback()
        if errors:
            raise TransactionRollbackError(exc, errors) from exc
        return False


def current_transaction():
    """当前事务（没有时返回 None）。用例在方法体内调它登记补偿。"""
    stack = _TX_STACK.get()
    return stack[-1] if stack else None


def transactional(name=None, requires_new=False):
    """@transactional 装饰器：把一个 L3 用例包进事务边界。

    name 是事务名（默认函数名）；requires_new=True 时即使已在事务
    里也另开一个（REQUIRES_NEW，本期未用，只留接口）。
    嵌套默认 REQUIRED：已在事务里时直接加入外层，不另开。
    """
    def decorator(fn):
        tx_name = name or fn.__name__

        @wraps(fn)
        def wrapper(*args, **kwargs):
            if _TX_STACK.get() and not requires_new:
                return fn(*args, **kwargs)
            with Transaction(tx_name):
                return fn(*args, **kwargs)

        return wrapper

    return decorator
