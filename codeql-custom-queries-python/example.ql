/**
 * @name Deteccion de ejecucion de codigo y deserializacion insegura
 * @description Localiza variantes de llamadas peligrosas a eval(), exec() o pickle.loads() que permiten ejecucion remota de codigo (RCE).
 * @kind problem
 * @problem.severity error
 * @id py/custom-unsafe-execution
 * @tags security
 *       external/cwe/cwe-094
 *       external/cwe/cwe-502
 */

import python

from Call call
where
  (
    call.getFunc().(Name).getId() in ["eval", "exec"]
    or
    call.getFunc().(Attribute).getName() in ["loads", "load"]
  )
select call, "Vulnerabilidad critica: llamada insegura que puede permitir ejecucion arbitraria de codigo o deserializacion peligrosa."
