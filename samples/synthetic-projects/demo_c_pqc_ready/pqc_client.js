// Demo C: Post-quantum JavaScript sample
import { MlKem768 } from "mlkem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";

export async function runPqcFlow() {
  const kem = new MlKem768();
  const sig = ml_dsa65;
  return { kem, sig };
}
