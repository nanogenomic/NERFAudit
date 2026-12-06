"""Curated registry of textbook mathematical, numerical, systems, and ML primitives.

Used by the Anti-Rebranding Novelty Gate (`nerf_audit.selfaudit.novelty_gate`) and
the Agent Novelty Index (`nerf_audit.selfaudit.novelty_index`) to map code idioms
and prose descriptions onto established open-science literature with exact
citations, years, search seeds, required stripped-baseline ablations, plus
pseudo-neuro rebranding and era/hype inflation detectors.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Dict, List, Pattern, Tuple

TEXTBOOK_PRIMITIVES: List[Dict[str, Any]] = [
    {
        "id": "cayley_transform",
        "canonical_name": "Cayley Transform",
        "citation": "Cayley (1846), Sur quelques proprietes des determinants gauches",
        "year": 1846,
        "domain": "lie_groups_linear_algebra",
        "code_patterns": [
            r"\b(?:associative_)?cayley\w*",
            r"\(\s*1(?:\.0)?\s*-\s*\w+\s*\)\s*/\s*\(\s*1(?:\.0)?\s*\+\s*\w+\s*\)",
            r"\(\s*I\s*-\s*0\.5\s*\*\s*A",
            r"c_rot\s*=.*inv_den",
        ],
        "prose_aliases": [
            r"\bcayley\s+transform\b",
            r"\bcayley[- ]skew\b",
            r"\bcayley\s+orthogonal\b",
            r"\(I\s*-\s*0\.5\*?A\)\^\{?-1\}?",
        ],
        "search_seeds": [
            "Cayley transform skew-symmetric orthogonal matrix",
            "Cayley parameterization orthogonal RNN state transition",
        ],
        "required_stripped_baseline": "Unconstrained linear transition or standard Givens/Householder orthogonal matrix without Cayley parameterization",
    },
    {
        "id": "anderson_acceleration",
        "canonical_name": "Anderson Acceleration (DIIS / Pulay Mixing)",
        "citation": "Anderson (1965), Iterative procedures for nonlinear integral equations; Walker & Ni (2011), SIAM J. Numer. Anal.",
        "year": 1965,
        "domain": "numerical_fixed_point",
        "code_patterns": [
            r"\banderson\w*",
            r"hist_r\.append\(",
            r"torch\.linalg\.solve\(\s*gram\s*\+",
            r"f_mix\s*-\s*\(1\.0\s*-\s*beta",
        ],
        "prose_aliases": [
            r"\banderson\s+acceleration\b",
            r"\banderson[- ]`?m",
            r"\bDIIS\b",
            r"\bPulay\s+mixing\b",
            r"Walker\s*(?:&|and)\s*Ni",
        ],
        "search_seeds": [
            "Anderson acceleration fixed point iteration Walker Ni",
            "Pulay DIIS Krylov fixed point mixing",
        ],
        "required_stripped_baseline": "Plain Picard fixed-point iteration and simple damped iteration (z_{k+1} = (1-beta)z_k + beta F(z_k))",
    },
    {
        "id": "moreau_yosida_proximal",
        "canonical_name": "Moreau-Yosida Proximal Operator / Envelope",
        "citation": "Moreau (1965), Proximite et dualite dans un espace hilbertien; Yosida (1966)",
        "year": 1965,
        "domain": "convex_optimization",
        "code_patterns": [
            r"\bmoreau\w*",
            r"\bproximal_(?:step|op|map)\b",
            r"torch\.relu\(\s*self\.r_clash\s*-",
        ],
        "prose_aliases": [
            r"\bmoreau[- ]yosida\b",
            r"\bmoreau\s+(?:wall|barrier|envelope|prox|jump)\b",
            r"\bproximal\s+operator\b",
        ],
        "search_seeds": [
            "Moreau-Yosida proximal operator regularization",
            "soft hinge repulsive steric penalty proximal projection",
        ],
        "required_stripped_baseline": "Standard soft quadratic hinge penalty / gradient descent step without Moreau envelope branding",
    },
    {
        "id": "rattle_shake_constraints",
        "canonical_name": "SHAKE / RATTLE Holonomic Constraint Projection",
        "citation": "Ryckaert, Ciccotti & Berendsen (1977) SHAKE; Andersen (1983) RATTLE, J. Comput. Phys.",
        "year": 1983,
        "domain": "molecular_dynamics",
        "code_patterns": [
            r"\b_?rattle\w*",
            r"\bshake_constraint\w*",
            r"\(L\s*-\s*self\.bond_len\)\s*\*\s*v\s*/",
        ],
        "prose_aliases": [
            r"\bRATTLE\b",
            r"\bSHAKE\b",
            r"Andersen\s+1983",
            r"holonomic\s+(?:bond\s+)?constraint\s+projection",
        ],
        "search_seeds": [
            "RATTLE SHAKE molecular dynamics bond length constraint projection",
            "Andersen 1983 RATTLE velocity Verlet constraints",
        ],
        "required_stripped_baseline": "Standard SHAKE/RATTLE iterative bond-length projection or harmonic bond spring penalty",
    },
    {
        "id": "floyd_warshall_tropical_closure",
        "canonical_name": "Floyd-Warshall / Tropical (Min-Plus) Metric Closure",
        "citation": "Floyd (1962), Warshall (1962); Cuninghame-Green (1979), Minimax Algebra",
        "year": 1962,
        "domain": "graph_algorithms_tropical_algebra",
        "code_patterns": [
            r"D_A\.unsqueeze\(-1\)\s*\+\s*D\.unsqueeze\(1\)",
            r"torch\.min\([^)]*dim\s*=\s*2[^)]*\)\.values",
            r"receptor_(?:upper|lower)_closure",
            r"\btropical_?(?:closure|metric|semiring)\w*",
        ],
        "prose_aliases": [
            r"\bfloyd[- ]warshall\b",
            r"\bmin[- ]plus\b",
            r"\btropical\s+(?:semiring|metric|closure|triangle)\b",
            r"Cuninghame[- ]Green",
        ],
        "search_seeds": [
            "Floyd-Warshall min-plus tropical semiring shortest path closure",
            "distance geometry triangle inequality tightening Floyd Warshall",
        ],
        "required_stripped_baseline": "Standard 1-step Floyd-Warshall triangle-inequality tightening without tropical semiring rebranding",
    },
    {
        "id": "hillis_steele_blelloch_scan",
        "canonical_name": "Hillis-Steele / Blelloch Associative Parallel Prefix Scan",
        "citation": "Hillis & Steele (1986), Commun. ACM; Blelloch (1990), Prefix Sums and Their Applications",
        "year": 1986,
        "domain": "parallel_algorithms",
        "code_patterns": [
            r"stride\s*\*=\s*2",
            r"a00\[:, :-stride",
            r"associative_cayley_scan",
            r"\b(?:hillis_steele|blelloch|parallel_prefix_scan)\b",
        ],
        "prose_aliases": [
            r"\bhillis[- ]steele\b",
            r"\bblelloch\b",
            r"\bassociative\s+(?:parallel\s+)?prefix\s+scan\b",
        ],
        "search_seeds": [
            "Hillis-Steele Blelloch parallel prefix scan associative recurrence",
            "parallel scan 2x2 linear recurrence O(log L)",
        ],
        "required_stripped_baseline": "Sequential loop scan or standard associative matrix-vector prefix scan",
    },
    {
        "id": "bch_ecc",
        "canonical_name": "BCH Error-Correcting Code",
        "citation": "Hocquenghem (1959); Bose & Ray-Chaudhuri (1960), Information and Control",
        "year": 1960,
        "domain": "coding_theory",
        "code_patterns": [
            r"\bg_bch\b",
            r"\bh_bch\b",
            r"\bbch1575\b",
            r"syndrome_table",
            r"\bcw_bch\b",
        ],
        "prose_aliases": [
            r"\bBCH\s*\(\s*15\s*,\s*7\s*,\s*5\s*\)",
            r"\bBCH\s+(?:code|syndrome|ECC)\b",
            r"Bose[- ]Ray[- ]Chaudhuri",
        ],
        "search_seeds": [
            "BCH (15,7,5) error correcting code syndrome decoding",
            "Bose Ray-Chaudhuri Hocquenghem cyclic code",
        ],
        "required_stripped_baseline": "Uncoded routing bits or parity-check / repetition code baseline",
    },
    {
        "id": "hamming_ecc",
        "canonical_name": "Hamming (7,4,3) Error-Correcting Code",
        "citation": "Hamming (1950), Error detecting and error correcting codes, Bell Syst. Tech. J.",
        "year": 1950,
        "domain": "coding_theory",
        "code_patterns": [
            r"\bg_ham\b",
            r"\bh_ham\b",
            r"\bhamming743\b",
            r"\bham_lut\b",
        ],
        "prose_aliases": [
            r"\bHamming\s*\(\s*7\s*,\s*4\s*,\s*3\s*\)",
            r"\bHamming\s+(?:code|syndrome|ECC)\b",
        ],
        "search_seeds": [
            "Hamming (7,4,3) linear block code syndrome lookup",
        ],
        "required_stripped_baseline": "Uncoded bit transmission or single-parity check bit",
    },
    {
        "id": "gower_zca_whitening",
        "canonical_name": "Gower Double-Centering & ZCA / Tikhonov Whitening",
        "citation": "Gower (1966), Biometrika; Bell & Sejnowski (1997), Vision Research",
        "year": 1966,
        "domain": "multivariate_statistics",
        "code_patterns": [
            r"\bzca_?whiten\w*",
            r"\bdouble_center\w*",
            r"row_mean\s*\+\s*col_mean\s*-\s*grand_mean",
        ],
        "prose_aliases": [
            r"\bgower\s+double[- ]centering\b",
            r"\bZCA[- ]whiten\w*",
            r"\btikhonov\s+whiten\w*",
            r"\bBell[- ]Sejnowski\b",
        ],
        "search_seeds": [
            "Gower double centering Gram matrix distance matrix",
            "ZCA Mahalanobis whitening Tikhonov regularization",
        ],
        "required_stripped_baseline": "Standard feature centering / unit-variance standardization without ZCA whitening",
    },
    {
        "id": "pade_approximant",
        "canonical_name": "Pade Rational Approximant",
        "citation": "Pade (1892), Sur la representation approchee d'une fonction par des fractions rationnelles",
        "year": 1892,
        "domain": "numerical_analysis",
        "code_patterns": [
            r"\bpade\w*",
            r"rational_pow10",
            r"120\.0\s*\+\s*60\.0\s*\*\s*z\s*\+\s*12\.0\s*\*\s*z2",
        ],
        "prose_aliases": [
            r"\bpade(?:-\[\d+/\d+\])?\b",
            r"\brational\s+(?:exponential|logarithm|approximant)\b",
        ],
        "search_seeds": [
            "Pade [3/3] rational approximation exponential function",
        ],
        "required_stripped_baseline": "Direct IEEE-754 exp()/pow() or Taylor polynomial approximation",
    },
    {
        "id": "sinkhorn_knopp_ot",
        "canonical_name": "Sinkhorn-Knopp Matrix Scaling / Entropic Optimal Transport",
        "citation": "Sinkhorn & Knopp (1967); Cuturi (2013), Sinkhorn Distances, NeurIPS",
        "year": 1964,
        "domain": "optimal_transport",
        "code_patterns": [
            r"\bsinkhorn\w*",
            r"logsumexp\([^)]*dim\s*=\s*-1.*logsumexp\([^)]*dim\s*=\s*-2",
        ],
        "prose_aliases": [
            r"\bsinkhorn[- ]knopp\b",
            r"\bsinkhorn\s+(?:distance|scaling|transport|iteration)\b",
            r"\bentropic\s+optimal\s+transport\b",
            r"Cuturi\s+2013",
        ],
        "search_seeds": [
            "Sinkhorn-Knopp iterative scaling optimal transport Cuturi",
        ],
        "required_stripped_baseline": "Greedy nearest-neighbor assignment or single-step softmax normalization",
    },
    {
        "id": "lora_controlnet_zero_init",
        "canonical_name": "LoRA / ControlNet Zero-Init Residual Adapter",
        "citation": "Hu et al. (2021), LoRA (arXiv:2106.09685); Zhang et al. (2023), ControlNet",
        "year": 2021,
        "domain": "deep_learning_adapters",
        "code_patterns": [
            r"\balpha_0\b",
            r"zero_init_projection_pair",
            r"AsymmetricNonZeroJacobianGate",
            r"register_buffer\(\s*[\"']alpha_0[\"']",
            r"w0\s*=\s*torch\.zeros\(",
        ],
        "prose_aliases": [
            r"\balpha_0\s*>\s*0\b",
            r"\bW_0\s*==?\s*0\b",
            r"\bzero[- ]init(?:ialized)?\s+(?:output\s+)?(?:projection|residual|adapter|conv)\b",
            r"\bLoRA\b",
            r"\bControlNet\b",
        ],
        "search_seeds": [
            "LoRA zero initialized B matrix alpha scaling Hu 2021",
            "ControlNet zero convolution identity initialization Zhang 2023",
        ],
        "required_stripped_baseline": "Standard LoRA / ControlNet zero-initialized residual branch (y = x + alpha * W_out @ h with W_out = 0)",
    },
    {
        "id": "cayley_menger_determinant",
        "canonical_name": "Cayley-Menger Determinant / Signed Simplex Volume",
        "citation": "Cayley (1841), On a theorem in the geometry of position; Menger (1928)",
        "year": 1841,
        "domain": "distance_geometry",
        "code_patterns": [
            r"\bcayley_menger\w*",
            r"_det3\(",
            r"_cofactor3\(",
            r"v_chiral_cb",
        ],
        "prose_aliases": [
            r"\bcayley[- ]menger\b",
            r"\bsigned\s+tetrahedral\s+(?:chiral\s+)?volume\b",
        ],
        "search_seeds": [
            "Cayley-Menger determinant Euclidean distance geometry simplex volume",
        ],
        "required_stripped_baseline": "Standard pairwise distance residuals or standard 3x3 cross/dot scalar triple product",
    },
    {
        "id": "swar_wegner_popcount",
        "canonical_name": "SWAR / Wegner Bit-Parallel Population Count",
        "citation": "Wegner (1960), A technique for counting ones in a binary computer; Warren (2002) Hacker's Delight",
        "year": 1960,
        "domain": "bit_manipulation",
        "code_patterns": [
            r"0x5555555555555555",
            r"0x3333333333333333",
            r"0x0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]0[Ff]",
            r"_?swar_popcount\w*",
        ],
        "prose_aliases": [
            r"\bSWAR\b.*\bpopcount\b",
            r"\bpopcount\b",
            r"\bWegner\s+1960\b",
            r"\bXOR\+POPC\b",
        ],
        "search_seeds": [
            "SWAR bit-parallel popcount Wegner 1960 Hamming distance",
        ],
        "required_stripped_baseline": "Native hardware popcount / int.bit_count() or dense dot-product baseline",
    },
    {
        "id": "lloyd_kmeans_capacity_dual",
        "canonical_name": "Lloyd k-Means & Capacity-Constrained Dual Ascent",
        "citation": "Lloyd (1957/1982), Least squares quantization in PCM; Banerjee et al. / Asano et al. (2020)",
        "year": 1957,
        "domain": "clustering_quantization",
        "code_patterns": [
            r"\bcentroids\b.*torch\.argmin\(",
            r"occ\.scatter_add_\(",
            r"c_sum\.index_add_\(",
            r"capacity[-_]dual",
        ],
        "prose_aliases": [
            r"\blloyd\s+(?:quantization|algorithm|k-means)\b",
            r"\bcapacity[- ]dual\b",
            r"\bcapacity[- ]constrained\s+(?:k-means|clustering)\b",
            r"\bstarved\s+centroids\b",
        ],
        "search_seeds": [
            "Lloyd k-means clustering capacity-constrained dual ascent balanced Voronoi",
        ],
        "required_stripped_baseline": "Unconstrained Lloyd k-means (without dual bias) and Sinkhorn-Knopp balanced assignment",
    },
    {
        "id": "newton_schulz_polar_express",
        "canonical_name": "Newton-Schulz / Polar Express Matrix Orthogonalization",
        "citation": "Higham (2008), Functions of Matrices; Jordan et al. (2024) Muon / Polar Express",
        "year": 2008,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bnewton_schulz\w*",
            r"\bpolar_express\w*",
            r"zeropower_via_newtonschulz",
            r"3\.0\s*\*\s*\w+\s*-\s*\w+\s*@\s*\w+\.T\s*@\s*\w+",
        ],
        "prose_aliases": [
            r"\bnewton[- ]schulz\b",
            r"\bpolar\s+express\b",
            r"\bMuon\s+orthogonalization\b",
        ],
        "search_seeds": [
            "Newton-Schulz iteration matrix sign polar decomposition Higham",
        ],
        "required_stripped_baseline": "Exact SVD polar factor (U @ V^T) or unorthogonalized gradient update",
    },
    {
        "id": "henderson_hasselbalch",
        "canonical_name": "Henderson-Hasselbalch Acid-Base Titration Equation",
        "citation": "Henderson (1908), Am. J. Physiol.; Hasselbalch (1917)",
        "year": 1908,
        "domain": "physical_chemistry",
        "code_patterns": [
            r"\bion_pka\b",
            r"\bcompute_dynamic_charges\b",
            r"1\.0\s*/\s*\(\s*1\.0\s*\+\s*ratio\s*\)",
            r"\bpka\b.*\bph\b",
        ],
        "prose_aliases": [
            r"\bhenderson[- ]hasselbalch\b",
            r"\bpH\s+titration\b",
        ],
        "search_seeds": [
            "Henderson-Hasselbalch equation protein residue charge pKa titration",
        ],
        "required_stripped_baseline": "Static fixed residue formal charges at pH 7.0",
    },
    {
        "id": "engh_huber_bond_geometry",
        "canonical_name": "Engh-Huber Peptide Bond Geometry Parameters",
        "citation": "Engh & Huber (1991), Accurate bond and angle parameters for X-ray protein structure refinement, Acta Cryst. A",
        "year": 1991,
        "domain": "structural_biology",
        "code_patterns": [
            r"1\.458",
            r"1\.525",
            r"1\.231",
            r"3\.8038",
        ],
        "prose_aliases": [
            r"\bengh[- ]huber\b",
            r"111\.2\s*deg",
        ],
        "search_seeds": [
            "Engh Huber 1991 peptide backbone bond lengths angles",
        ],
        "required_stripped_baseline": "Idealized fixed backbone bond lengths without custom coordinate-frame claims",
    },
    {
        "id": "hodge_laplacian_spectral",
        "canonical_name": "Hodge / Graph Laplacian Spectral Decomposition",
        "citation": "Hodge (1941); Eckmann (1944); Lim (2020), Hodge Laplacians on Graphs, SIAM Rev.",
        "year": 1941,
        "domain": "algebraic_topology_spectral",
        "code_patterns": [
            r"\bhodge_(?:antisym|curl|laplacian|m)\w*",
            r"0\.5\s*\*\s*\(\s*\w+\s*-\s*\w+\.t\(\)\s*\)",
        ],
        "prose_aliases": [
            r"\bhodge\s+(?:1-)?laplacian\b",
            r"\bhodge\s+(?:decomposition|curl)\b",
            r"\bspectral\s+(?:graph\s+)?laplacian\b",
        ],
        "search_seeds": [
            "Hodge 1-Laplacian discrete exterior calculus antisymmetric curl",
        ],
        "required_stripped_baseline": "Standard symmetric linear projection / undirected graph Laplacian without Hodge curl channel",
    },
    {
        "id": "clifford_haar_random_projection",
        "canonical_name": "Clifford / Haar Random Orthogonal Projections",
        "citation": "Diaconis & Shahshahani (1987); Johnson & Lindenstrauss (1984); Gottesman (1998)",
        "year": 1984,
        "domain": "random_projections",
        "code_patterns": [
            r"control_mode\s*=\s*[\"']clifford[\"']",
            r"\bhaar_proj\w*",
            r"\bclifford_codebook\b",
        ],
        "prose_aliases": [
            r"\bclifford\s+(?:codebook|random|control)\b",
            r"\bHaar\s+random\s+(?:projection|orthogonal)\b",
            r"Johnson[- ]Lindenstrauss",
        ],
        "search_seeds": [
            "Haar random orthogonal projection Johnson Lindenstrauss Clifford baseline",
        ],
        "required_stripped_baseline": "Standard Gaussian / Haar random orthogonal matrix baseline",
    },
    {
        "id": "lipschitz_cummin_envelope",
        "canonical_name": "Lipschitz Prefix/Suffix Cummin Envelope (1D Infimal Convolution)",
        "citation": "Rockafellar (1970) Convex Analysis; Felzenszwalb & Huttenlocher (2012) Distance Transforms",
        "year": 1970,
        "domain": "convex_analysis",
        "code_patterns": [
            r"torch\.cummin\(",
            r"chain_infimal_closure",
        ],
        "prose_aliases": [
            r"\binfimal\s+convolution\b",
            r"\bLipschitz\s+(?:envelope|minorant)\b",
            r"\bprefix\s+cummin\b",
        ],
        "search_seeds": [
            "1D infimal convolution Lipschitz envelope cummin distance transform",
        ],
        "required_stripped_baseline": "Iterative pairwise edge relaxation or standard 1D chain smoothing",
    },
    {
        "id": "hard_sigmoid_early_exit_act",
        "canonical_name": "Hard-Sigmoid Adaptive Computation Time (ACT) Early Exit",
        "citation": "Graves (2016), Adaptive Computation Time for Recurrent Neural Networks (arXiv:1603.08983)",
        "year": 2016,
        "domain": "adaptive_compute",
        "code_patterns": [
            r"_zero_exp_hard_sigmoid",
            r"ZeroExpHardSigmoidGate",
            r"torch\.clamp\(\s*0\.2\s*\*\s*\w+\s*\+\s*0\.5\s*,\s*0\.0\s*,\s*1\.0\s*\)",
            r"\bt_adapt\b",
        ],
        "prose_aliases": [
            r"\badaptive\s+(?:depth|computation\s+time)\s+halting\b",
            r"\bhard[- ]?sigmoid\s+(?:gate|halting|early\s+exit)\b",
            r"Graves\s+2016",
        ],
        "search_seeds": [
            "Adaptive Computation Time Graves 2016 early exit Transformer depth halting",
        ],
        "required_stripped_baseline": "Uniform fixed depth (T=3) and standard learned linear threshold early-exit gate",
    },
    {
        "id": "kronecker_kfac_soap",
        "canonical_name": "Kronecker-Factored Preconditioning (K-FAC / Shampoo / SOAP)",
        "citation": "Martens & Grosse (2015), K-FAC (ICML); Gupta et al. (2018) Shampoo; Vyas et al. (2024) SOAP",
        "year": 2015,
        "domain": "second_order_optimization",
        "code_patterns": [
            r"\bkfac\b",
            r"\bkronecker_(?:precond|factor)\w*",
            r"\bsoap_optim\w*",
            r"torch\.kron\(",
        ],
        "prose_aliases": [
            r"\bK-FAC\b",
            r"\bKronecker[- ]factored\b",
            r"\bSOAP\b.*\bprecondition",
            r"\bShampoo\b.*\bprecondition",
        ],
        "search_seeds": [
            "K-FAC Kronecker-factored approximate curvature SOAP Shampoo preconditioner",
        ],
        "required_stripped_baseline": "Diagonal AdamW / RMSProp preconditioning without Kronecker factors",
    },
    {
        "id": "woodbury_matrix_identity",
        "canonical_name": "Woodbury / Sherman-Morrison Matrix Inversion Identity",
        "citation": "Woodbury (1950), Inverting modified matrices; Sherman & Morrison (1950)",
        "year": 1950,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bwoodbury\w*",
            r"\bsherman_morrison\w*",
        ],
        "prose_aliases": [
            r"\bwoodbury\s+(?:matrix\s+)?(?:identity|formula|update|low[- ]rank|consolidat\w*)\b",
            r"\bsherman[- ]morrison\b",
        ],
        "search_seeds": [
            "Woodbury matrix identity Sherman Morrison low rank inverse update",
        ],
        "required_stripped_baseline": "Direct dense Cholesky/LU solve of the unmodified system",
    },
    {
        "id": "product_key_memory",
        "canonical_name": "Product-Key Memory (PKM)",
        "citation": "Lample et al. (2019), Large Memory Layers with Product Keys (NeurIPS)",
        "year": 2019,
        "domain": "neural_memory",
        "code_patterns": [
            r"\bproduct_key\w*",
            r"\bpkm_(?:layer|mem|keys)\w*",
        ],
        "prose_aliases": [
            r"\bproduct[- ]key\s+memory\b",
            r"Lample\s+(?:et\s+al\.?\s+)?2019",
        ],
        "search_seeds": [
            "Large Memory Layers with Product Keys Lample 2019",
        ],
        "required_stripped_baseline": "Standard FFN / flat key-value lookup without Cartesian product keys",
    },
    {
        "id": "hypernetworks",
        "canonical_name": "HyperNetworks (Weight-Generating Networks)",
        "citation": "Ha, Dai & Le (2016), HyperNetworks (ICLR 2017, arXiv:1609.09106)",
        "year": 2016,
        "domain": "meta_learning_architecture",
        "code_patterns": [
            r"\bhypernet(?:work)?\w*",
        ],
        "prose_aliases": [
            r"\bhypernetwork\w*\b",
            r"Ha\s+(?:et\s+al\.?\s+)?2016",
        ],
        "search_seeds": [
            "HyperNetworks Ha Dai Le 2016 weight generating network",
        ],
        "required_stripped_baseline": "Direct static parameter matrix without hypernetwork weight generation",
    },
    {
        "id": "conformal_geometric_algebra_cl41",
        "canonical_name": "Conformal Geometric Algebra Cl(4,1) Null-Cone Sphere Model",
        "citation": "Li, Hestenes & Rockwood (2001), Generalized Homogeneous Coordinates for Computational Geometry",
        "year": 2001,
        "domain": "geometric_algebra",
        "code_patterns": [
            r"\bcga_null_\w+",
            r"conformal_null_cone",
            r"torch\.cat\(\s*\[\s*\w+\s*,\s*0\.5\s*\*\s*\w+\s*,\s*ones\s*\]",
        ],
        "prose_aliases": [
            r"\bCl\(\s*4\s*,\s*1\s*\)",
            r"\bconformal\s+geometric\s+algebra\b",
            r"\bnull[- ]cone\s+(?:sphere|lift)\b",
            r"Hestenes\s+(?:1960s|2001)",
        ],
        "search_seeds": [
            "Conformal Geometric Algebra Cl(4,1) null cone sphere intersection Hestenes Li",
        ],
        "required_stripped_baseline": "Direct Euclidean squared-distance residual ||x - a||^2 - d^2 without 5D Cl(4,1) lift",
    },
    {
        "id": "kalman_rls_filter",
        "canonical_name": "Kalman Filter / Recursive Least Squares (RLS)",
        "citation": "Kalman (1960), A new approach to linear filtering; Plackett (1950) RLS",
        "year": 1960,
        "domain": "filtering_estimation",
        "code_patterns": [
            r"\bkalman_(?:gain|update|filter)\w*",
            r"\brls_(?:update|filter)\w*",
        ],
        "prose_aliases": [
            r"\bkalman\s+filter\b",
            r"\brecursive\s+least\s+squares\b",
        ],
        "search_seeds": [
            "Kalman filter recursive least squares state estimation",
        ],
        "required_stripped_baseline": "Exponential moving average (EMA) or unweighted least-squares update",
    },
    {
        "id": "langevin_mala_dynamics",
        "canonical_name": "Langevin / Metropolis-Adjusted Langevin Algorithm (MALA)",
        "citation": "Rossky, Doll & Friedman (1978); Roberts & Tweedie (1996) MALA",
        "year": 1978,
        "domain": "monte_carlo_sampling",
        "code_patterns": [
            r"\blangevin_step\b",
            r"\bmala_step\b",
        ],
        "prose_aliases": [
            r"\blangevin\s+dynamics\b",
            r"\bMALA\b",
            r"\bunadjusted\s+langevin\b",
        ],
        "search_seeds": [
            "Metropolis-adjusted Langevin algorithm MALA score-based sampling",
        ],
        "required_stripped_baseline": "Deterministic gradient descent without Brownian noise term",
    },
    {
        "id": "kabsch_alignment",
        "canonical_name": "Kabsch / Procrustes Rigid-Body Alignment",
        "citation": "Kabsch (1976), A solution for the best rotation to relate two sets of vectors, Acta Cryst. A",
        "year": 1976,
        "domain": "structural_geometry",
        "code_patterns": [
            r"\bkabsch_?(?:align|rmsd)?\b",
            r"\bprocrustes\b",
        ],
        "prose_aliases": [
            r"\bkabsch\s+(?:alignment|algorithm)\b",
            r"\borthogonal\s+procrustes\b",
        ],
        "search_seeds": [
            "Kabsch algorithm SVD optimal rotation rigid body alignment",
        ],
        "required_stripped_baseline": "Center-of-mass translation alignment without optimal rotation",
    },
    {
        "id": "gram_schmidt_qr",
        "canonical_name": "Gram-Schmidt Orthogonalization / QR Decomposition",
        "citation": "Gram (1883); Schmidt (1907); Francis (1961) QR",
        "year": 1907,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"torch\.linalg\.qr\(",
            r"np\.linalg\.qr\(",
            r"\bgram_schmidt\b",
        ],
        "prose_aliases": [
            r"\bgram[- ]schmidt\b",
            r"\bQR\s+decomposition\b",
        ],
        "search_seeds": [
            "Gram-Schmidt orthogonalization QR decomposition",
        ],
        "required_stripped_baseline": "Unorthogonalized dense linear projection",
    },
    {
        "id": "spectral_norm_power_iter",
        "canonical_name": "Spectral Normalization / Power Iteration",
        "citation": "von Mises & Pollaczek-Geiringer (1929); Miyato et al. (2018) Spectral Normalization",
        "year": 1929,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bspectral_norm\b",
            r"\bpower_iteration\b",
        ],
        "prose_aliases": [
            r"\bspectral\s+norm(?:alization)?\b",
            r"\bpower\s+iteration\b",
        ],
        "search_seeds": [
            "power iteration spectral normalization Miyato 2018",
        ],
        "required_stripped_baseline": "Frobenius norm scaling or unnormalized weights",
    },
    {
        "id": "rotary_rope_embeddings",
        "canonical_name": "Rotary Position Embeddings (RoPE)",
        "citation": "Su et al. (2021), RoFormer: Enhanced Transformer with Rotary Position Embedding",
        "year": 2021,
        "domain": "sequence_modeling",
        "code_patterns": [
            r"\bapply_rotary\w*",
            r"\brope_?(?:cos|sin|freqs|embed)\b",
        ],
        "prose_aliases": [
            r"\brotary\s+position(?:al)?\s+embedding\b",
            r"\bRoPE\b",
        ],
        "search_seeds": [
            "RoFormer rotary position embedding Su 2021",
        ],
        "required_stripped_baseline": "Additive absolute or sinusoidal positional encoding",
    },
    {
        "id": "low_rank_svd",
        "canonical_name": "Low-Rank Singular Value Decomposition (Eckart-Young-Mirsky)",
        "citation": "Eckart & Young (1936), Psychometrika; Golub & Van Loan",
        "year": 1936,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"torch\.linalg\.svd\(",
            r"torch\.svd_lowrank\(",
            r"np\.linalg\.svd\(",
        ],
        "prose_aliases": [
            r"\blow[- ]rank\s+SVD\b",
            r"\btruncated\s+SVD\b",
            r"\bEckart[- ]Young\b",
        ],
        "search_seeds": [
            "Eckart-Young truncated low-rank SVD",
        ],
        "required_stripped_baseline": "Full-rank dense matrix or random low-rank sketch",
    },
    {
        "id": "adam_rmsprop_momentum",
        "canonical_name": "Adam / RMSProp / Polyak Heavy-Ball Momentum",
        "citation": "Polyak (1964); Tieleman & Hinton (2012) RMSProp; Kingma & Ba (2014) Adam",
        "year": 2014,
        "domain": "first_order_optimization",
        "code_patterns": [
            r"optim\.(?:AdamW?|RMSprop|SGD)\(",
            r"\bexp_avg_sq\b",
        ],
        "prose_aliases": [
            r"\bAdamW?\b",
            r"\bRMSProp\b",
            r"\bPolyak\s+momentum\b",
        ],
        "search_seeds": [
            "Adam adaptive moment estimation Kingma Ba 2014",
        ],
        "required_stripped_baseline": "Vanilla SGD without adaptive second-moment scaling",
    },
    {
        "id": "simulated_annealing",
        "canonical_name": "Simulated Annealing",
        "citation": "Kirkpatrick, Gelatt & Vecchi (1983), Science",
        "year": 1983,
        "domain": "combinatorial_optimization",
        "code_patterns": [
            r"\bsimulated_annealing\b",
            r"\banneal_temp\b",
        ],
        "prose_aliases": [
            r"\bsimulated\s+annealing\b",
            r"Kirkpatrick\s+(?:et\s+al\.?\s+)?1983",
        ],
        "search_seeds": [
            "Simulated annealing Kirkpatrick Gelatt Vecchi 1983",
        ],
        "required_stripped_baseline": "Constant-temperature local search or greedy descent",
    },
    {
        "id": "metropolis_hastings",
        "canonical_name": "Metropolis-Hastings Markov Chain Monte Carlo",
        "citation": "Metropolis et al. (1953), J. Chem. Phys.; Hastings (1970), Biometrika",
        "year": 1953,
        "domain": "monte_carlo_sampling",
        "code_patterns": [
            r"\bmetropolis_hastings\b",
            r"\bmh_accept\b",
        ],
        "prose_aliases": [
            r"\bmetropolis[- ]hastings\b",
            r"\bMetropolis\s+criterion\b",
        ],
        "search_seeds": [
            "Metropolis-Hastings MCMC acceptance ratio 1953 1970",
        ],
        "required_stripped_baseline": "Uniform random proposal or greedy hill climbing",
    },
    {
        "id": "dft_chebyshev_basis",
        "canonical_name": "Discrete Fourier / Chebyshev Polynomial Basis",
        "citation": "Cooley & Tukey (1965) FFT; Chebyshev (1854)",
        "year": 1854,
        "domain": "spectral_methods",
        "code_patterns": [
            r"torch\.fft\.",
            r"\bchebyshev_?(?:basis|poly)\b",
        ],
        "prose_aliases": [
            r"\bdiscrete\s+fourier\b",
            r"\bchebyshev\s+(?:basis|polynomial)\b",
            r"\bFFT\b",
        ],
        "search_seeds": [
            "Chebyshev polynomial spectral basis discrete Fourier transform",
        ],
        "required_stripped_baseline": "Standard monomial or pointwise spatial representation",
    },
    {
        "id": "dijkstra_bellman_ford",
        "canonical_name": "Dijkstra / Bellman-Ford Shortest-Path Relaxation",
        "citation": "Dijkstra (1959), Numer. Math.; Bellman (1958); Ford (1956)",
        "year": 1958,
        "domain": "graph_algorithms",
        "code_patterns": [
            r"\bdijkstra\b",
            r"\bbellman_ford\b",
        ],
        "prose_aliases": [
            r"\bdijkstra\b",
            r"\bbellman[- ]ford\b",
        ],
        "search_seeds": [
            "Dijkstra Bellman-Ford shortest path dynamic programming",
        ],
        "required_stripped_baseline": "BFS hop-count or unrelaxed edge distances",
    },
    {
        "id": "conjugate_gradient",
        "canonical_name": "Conjugate Gradient Method",
        "citation": "Hestenes & Stiefel (1952), Methods of conjugate gradients for solving linear systems",
        "year": 1952,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"\bconjugate_gradient\b",
            r"\bcg_solve\b",
        ],
        "prose_aliases": [
            r"\bconjugate\s+gradient\b",
            r"Hestenes\s*(?:&|and)\s*Stiefel",
        ],
        "search_seeds": [
            "Conjugate gradient Hestenes Stiefel 1952",
        ],
        "required_stripped_baseline": "Steepest gradient descent without conjugate directions",
    },
    {
        "id": "bfgs_lbfgs",
        "canonical_name": "BFGS / L-BFGS Quasi-Newton Optimization",
        "citation": "Broyden, Fletcher, Goldfarb & Shanno (1970); Liu & Nocedal (1989) L-BFGS",
        "year": 1970,
        "domain": "numerical_optimization",
        "code_patterns": [
            r"\blbfgs\b",
            r"optim\.LBFGS\(",
            r"scipy\.optimize\.minimize.*BFGS",
        ],
        "prose_aliases": [
            r"\bL-?BFGS\b",
            r"\bquasi[- ]Newton\b",
        ],
        "search_seeds": [
            "L-BFGS limited memory quasi-Newton Liu Nocedal 1989",
        ],
        "required_stripped_baseline": "First-order gradient descent without secant Hessian approximation",
    },
    {
        "id": "cholesky_lu_solve",
        "canonical_name": "Cholesky / LU Direct Linear Solve",
        "citation": "Cholesky (1924); Turing (1948) LU decomposition",
        "year": 1924,
        "domain": "numerical_linear_algebra",
        "code_patterns": [
            r"torch\.linalg\.cholesky\(",
            r"torch\.cholesky_solve\(",
            r"torch\.linalg\.lu\(",
            r"torch\.linalg\.solve\(",
        ],
        "prose_aliases": [
            r"\bCholesky\s+(?:decomposition|factorization|solve)\b",
            r"\bLU\s+(?:decomposition|factorization|solve)\b",
        ],
        "search_seeds": [
            "Cholesky LU decomposition direct linear system solve",
        ],
        "required_stripped_baseline": "Standard direct linear solver without novel geometry claims",
    },
    {
        "id": "softmax_temperature_scaling",
        "canonical_name": "Softmax Temperature Scaling (Gibbs / Boltzmann Distribution)",
        "citation": "Boltzmann (1877); Bridle (1990); Guo et al. (2017) Calibration",
        "year": 1990,
        "domain": "probability_calibration",
        "code_patterns": [
            r"(?:F|torch)\.softmax\([^)]*/\s*(?:temp|tau|temperature)",
            r"torch\.softmax\(\s*logits\s*,\s*dim\s*=\s*-1\s*\)",
        ],
        "prose_aliases": [
            r"\btemperature\s+scaling\b",
            r"\bBoltzmann\s+entropy\b",
            r"\bGibbs\s+distribution\b",
        ],
        "search_seeds": [
            "temperature scaling softmax calibration Boltzmann Gibbs distribution",
        ],
        "required_stripped_baseline": "Unscaled argmax or T=1.0 softmax",
    },
    {
        "id": "fisher_lda",
        "canonical_name": "Fisher Linear Discriminant Analysis (Fisher-LDA)",
        "citation": "Fisher (1936), The use of multiple measurements in taxonomic problems, Ann. Eugen.; Rao (1948)",
        "year": 1936,
        "domain": "statistical_classification",
        "code_patterns": [
            r"\bfisher_?lda\w*",
            r"\blinear_discriminant\w*",
            r"\bwithin_class_scatter\b",
            r"\bbetween_class_scatter\b",
            r"\bLinearDiscriminantAnalysis\(",
        ],
        "prose_aliases": [
            r"\bfisher[- ]?LDA\b",
            r"\bfisher(?:'s)?\s+linear\s+discriminant\b",
            r"\bFisher\s+(?:discriminant|criterion)\b",
        ],
        "search_seeds": [
            "Fisher linear discriminant analysis LDA within-class scatter 1936",
        ],
        "required_stripped_baseline": "Standard linear logistic regression or Euclidean centroid difference without scatter whitening",
    },
    {
        "id": "cayley_so2_rotor",
        "canonical_name": "2x2 SO(2) Rational Cayley Rotor / Givens Plane Rotation",
        "citation": "Cayley (1846); Givens (1958), Computation of plane unitary rotations, J. SIAM",
        "year": 1846,
        "domain": "lie_groups_linear_algebra",
        "code_patterns": [
            r"\bcayley_?2x2\w*",
            r"\bso2_rotor\w*",
            r"\brational_cayley_?(?:2x2|rotor)\w*",
            r"\bgivens_rot\w*",
            r"\(\s*1(?:\.0)?\s*-\s*\w+\s*\*\*\s*2\s*\)\s*/\s*\(\s*1(?:\.0)?\s*\+\s*\w+\s*\*\*\s*2\s*\)",
        ],
        "prose_aliases": [
            r"\bcayley\s+2x2\s+(?:SO\(2\)\s+)?rotor\b",
            r"\brational\s+cayley\s+2x2\b",
            r"\bSO\(2\)\s+(?:cayley|rational)\s+rot\w*\b",
            r"\bGivens\s+(?:plane\s+)?rotation\b",
        ],
        "search_seeds": [
            "Cayley 2x2 SO(2) rational rotation Givens plane rotation orthogonal parameterization",
        ],
        "required_stripped_baseline": "Standard trigonometric cos/sin Givens rotation or unconstrained 2x2 block linear layer",
    },
    {
        "id": "rational_pade_activation_pau",
        "canonical_name": "Pade Activation Unit (PAU) / Rational Neural Activation",
        "citation": "Molina, Schramowski & Kersting (2020), Pade Activation Units: End-to-End Learning of Flexible Activation Functions in Deep Networks (ICLR)",
        "year": 2020,
        "domain": "neural_activations",
        "code_patterns": [
            r"\bpade_?(?:22|32|glu|act|unit|activation)\w*",
            r"\bPade(?:22|32)?(?:GLU|Activation|Unit)\b",
            r"\bpau_act\w*",
            r"\brational_activation\w*",
        ],
        "prose_aliases": [
            r"\bpad[eé]\s+(?:activation|unit|GLU|rational\s+unit)\b",
            r"\bPade22\w*\b",
            r"\brational\s+(?:neural\s+)?activation\s+(?:function|unit)\b",
            r"Molina\s+(?:et\s+al\.?\s+)?2020",
        ],
        "search_seeds": [
            "Pade Activation Units PAU rational activation Molina Schramowski Kersting ICLR 2020",
        ],
        "required_stripped_baseline": "Standard SiLU / GELU / SwiGLU activation matched on parameter count and FLOPs",
    },
    {
        "id": "cauchy_lorentzian_kernel",
        "canonical_name": "Cauchy / Lorentzian Heavy-Tailed Kernel (Student-t Affinity)",
        "citation": "Cauchy (1853); van der Maaten & Hinton (2008), Visualizing Data using t-SNE, JMLR",
        "year": 1853,
        "domain": "kernel_methods",
        "code_patterns": [
            r"\bcauchy_?(?:lorentzian|kernel|attn|attention|affinity)\w*",
            r"\blorentzian_?kernel\w*",
            r"1\.0\s*/\s*\(\s*1\.0\s*\+\s*dist(?:_sq|2)\s*/",
        ],
        "prose_aliases": [
            r"\bcauchy[- /]lorentzian\s+(?:kernel|attention|similarity|affinity)\b",
            r"\blorentzian\s+kernel\b",
            r"\bcauchy\s+kernel\b",
            r"\bheavy[- ]tailed\s+Student[- ]t\s+kernel\b",
        ],
        "search_seeds": [
            "Cauchy Lorentzian heavy-tailed kernel Student-t affinity t-SNE attention",
        ],
        "required_stripped_baseline": "Standard Gaussian RBF / scaled dot-product softmax kernel",
    },
    {
        "id": "modern_hopfield_network",
        "canonical_name": "Modern Hopfield Network / Dense Associative Memory",
        "citation": "Hopfield (1982), PNAS; Krotov & Hopfield (2016), NeurIPS; Ramsauer et al. (2020), Hopfield Networks is All You Need (ICLR 2021)",
        "year": 2020,
        "domain": "associative_memory",
        "code_patterns": [
            r"\bhopfield_?(?:layer|step|flow|energy|memory|update|net)\w*",
            r"\bModernHopfield\w*",
            r"\bdense_associative_memory\w*",
        ],
        "prose_aliases": [
            r"\bmodern\s+hopfield\b",
            r"\bhopfield\s+(?:network|energy|flow|associative\s+memory)\b",
            r"\bdense\s+associative\s+memory\b",
            r"Ramsauer\s+(?:et\s+al\.?\s+)?2020",
        ],
        "search_seeds": [
            "Modern Hopfield Networks Dense Associative Memory Ramsauer Krotov 2020",
        ],
        "required_stripped_baseline": "Standard single-step scaled dot-product cross-attention over memory keys/values",
    },
    {
        "id": "elastic_weight_consolidation",
        "canonical_name": "Elastic Weight Consolidation (EWC) / Diagonal Fisher Penalty",
        "citation": "Kirkpatrick et al. (2017), Overcoming catastrophic forgetting in neural networks, PNAS",
        "year": 2017,
        "domain": "continual_learning",
        "code_patterns": [
            r"\bewc_(?:loss|penalty|fisher|reg)\w*",
            r"\bfisher_diag\w*\s*\*\s*\(\s*param\s*-\s*(?:old|anchor|star)_param",
            r"\bElasticWeightConsolidation\b",
        ],
        "prose_aliases": [
            r"\belastic\s+weight\s+consolidation\b",
            r"\bEWC\b",
            r"\bdiagonal\s+Fisher\s+(?:penalty|regulariz\w*)\b",
            r"Kirkpatrick\s+(?:et\s+al\.?\s+)?2017",
        ],
        "search_seeds": [
            "Elastic Weight Consolidation EWC Kirkpatrick 2017 PNAS catastrophic forgetting",
        ],
        "required_stripped_baseline": "Isotropic L2 weight anchor penalty ||theta - theta_0||^2 without Fisher weighting",
    },
    {
        "id": "prioritized_experience_replay",
        "canonical_name": "Prioritized Experience Replay (PER)",
        "citation": "Lin (1992), Self-improving reactive agents; Schaul et al. (2015/2016), Prioritized Experience Replay (ICLR)",
        "year": 2015,
        "domain": "reinforcement_and_continual_learning",
        "code_patterns": [
            r"\bprioritized_(?:experience_)?replay\w*",
            r"\breplay_?(?:buffer|queue|priority|replayer)\w*",
            r"\bSumTree\b",
            r"\bis_weights\b.*td_error",
        ],
        "prose_aliases": [
            r"\bprioritized\s+(?:experience\s+)?replay\b",
            r"\bexperience\s+replay\s+buffer\b",
            r"\bimportance[- ]sampling\s+replay\b",
            r"Schaul\s+(?:et\s+al\.?\s+)?2015",
        ],
        "search_seeds": [
            "Prioritized Experience Replay Schaul 2015 ICLR importance sampling buffer",
        ],
        "required_stripped_baseline": "Uniform random FIFO replay buffer without priority weighting",
    },
    {
        "id": "offline_consolidation_wake_sleep",
        "canonical_name": "Wake-Sleep / Complementary Learning Systems Offline Consolidation",
        "citation": "Hinton, Dayan, Frey & Neal (1995), Science; McClelland, McNaughton & O'Reilly (1995), Psychol. Rev.; Tononi & Cirelli (2006)",
        "year": 1995,
        "domain": "continual_learning",
        "code_patterns": [
            r"\bwake_?sleep\w*",
            r"\boffline_?consolidat\w*",
            r"\bepisodic_?(?:buffer|tag_buffer|memory_consolidat)\w*",
            r"\bsleep_?(?:phase|cycle|consolidat)\w*",
        ],
        "prose_aliases": [
            r"\bwake[- ]sleep\s+(?:algorithm|consolidation|cycle)\b",
            r"\bcomplementary\s+learning\s+systems\b",
            r"\boffline\s+(?:weight|memory|replay)\s+consolidation\b",
            r"Hinton\s+(?:et\s+al\.?\s+)?1995",
        ],
        "search_seeds": [
            "Wake-Sleep algorithm Hinton 1995 Complementary Learning Systems offline consolidation",
        ],
        "required_stripped_baseline": "Standard periodic offline fine-tuning / SGD replay over buffered examples",
    },
    {
        "id": "speculative_decoding",
        "canonical_name": "Speculative Decoding / Draft-Verify Rejection Sampling",
        "citation": "Leviathan, Kalman & Matias (2023), Fast Inference from Transformers via Speculative Decoding (ICML); Chen et al. (2023)",
        "year": 2023,
        "domain": "llm_inference_systems",
        "code_patterns": [
            r"\bspeculative_?decod\w*",
            r"\bdraft_(?:model|tokens|verify)\w*",
            r"\bverify_draft\w*",
            r"\brejection_sample_draft\w*",
        ],
        "prose_aliases": [
            r"\bspeculative\s+decoding\b",
            r"\bdraft[- ]and[- ]verify\b",
            r"\bLeviathan\s+(?:et\s+al\.?\s+)?2023\b",
            r"\bblockwise\s+parallel\s+decoding\b",
        ],
        "search_seeds": [
            "Speculative decoding Leviathan Kalman Matias ICML 2023 draft model verification",
        ],
        "required_stripped_baseline": "Standard autoregressive single-token greedy/top-p decoding without draft model",
    },
    {
        "id": "ring_buffer_kv_streaming",
        "canonical_name": "Ring-Buffer / Sliding-Window KV Cache & Attention Sinks",
        "citation": "Beltagy et al. (2020), Longformer; Xiao et al. (2023), Efficient Streaming Language Models with Attention Sinks (ICLR 2024)",
        "year": 2023,
        "domain": "llm_inference_systems",
        "code_patterns": [
            r"\bring_buffer_?kv\w*",
            r"\bsliding_window_?(?:kv|cache|attn)\w*",
            r"\battention_sink\w*",
            r"\bkv_ring\w*",
        ],
        "prose_aliases": [
            r"\bring[- ]buffer\s+KV\b",
            r"\battention\s+sinks?\b",
            r"\bStreamingLLM\b",
            r"\bsliding[- ]window\s+(?:KV|attention)\b",
        ],
        "search_seeds": [
            "StreamingLLM attention sinks sliding window ring buffer KV cache Xiao 2023",
        ],
        "required_stripped_baseline": "Fixed-window truncation or standard dense KV cache baseline",
    },
    {
        "id": "ivf_pq_rabitq_ann",
        "canonical_name": "IVF / Product Quantization / RaBitQ Approximate Nearest Neighbors",
        "citation": "Jegou, Douze & Schmid (2011), Product Quantization for Nearest Neighbor Search, IEEE TPAMI; Gao & Long (2024), RaBitQ (SIGMOD)",
        "year": 2011,
        "domain": "vector_search_quantization",
        "code_patterns": [
            r"\bivf_?pq\w*",
            r"\brabitq\w*",
            r"\bproduct_quantiz\w*",
            r"\binverted_file_index\w*",
            r"\bcentroid_pyramid\w*",
        ],
        "prose_aliases": [
            r"\bIVF[-/ ]?PQ\b",
            r"\bRaBitQ\b",
            r"\bproduct\s+quantization\b",
            r"\binverted\s+file\s+(?:index|ANN)\b",
            r"\bhierarchical\s+(?:k-means|centroid)\s+(?:tree|pyramid)\b",
        ],
        "search_seeds": [
            "IVF PQ product quantization Jegou 2011 RaBitQ Gao Long SIGMOD 2024 ANN search",
        ],
        "required_stripped_baseline": "Flat exact L2/cosine scan and standard 1-level IVF-Flat k-means index",
    },
    {
        "id": "gpudirect_nvme_kv_offload",
        "canonical_name": "GPUDirect / NVMe / Host-DRAM Paged KV & Tensor Offload",
        "citation": "Aminabadi et al. (2022), DeepSpeed-Inference; Kwon et al. (2023), PagedAttention / vLLM (SOSP); NVIDIA GPUDirect Storage",
        "year": 2023,
        "domain": "gpu_systems",
        "code_patterns": [
            r"\bgpudirect\w*",
            r"\bnvme_?offload\w*",
            r"\bpaged_(?:kv|attention|cache)\w*",
            r"\bkv_offload\w*",
            r"\bpin_memory\s*=\s*True.*non_blocking\s*=\s*True",
        ],
        "prose_aliases": [
            r"\bGPUDirect\b",
            r"\bNVMe\s+(?:I/O\s+)?offload\b",
            r"\bPagedAttention\b",
            r"\bhost[- ]DRAM\s+KV\s+offload\b",
        ],
        "search_seeds": [
            "GPUDirect Storage NVMe KV cache offload PagedAttention vLLM SOSP 2023",
        ],
        "required_stripped_baseline": "Standard synchronous cudaMemcpy host staging or in-VRAM static cache",
    },
    {
        "id": "representation_engineering_steering",
        "canonical_name": "Representation Engineering / Contrastive Activation Steering",
        "citation": "Zou et al. (2023), Representation Engineering (arXiv:2310.01405); Turner et al. (2023), Activation Addition; Rimsky et al. (2024), CAA",
        "year": 2023,
        "domain": "mechanistic_interpretability",
        "code_patterns": [
            r"\bsteering_vec(?:tor)?\w*",
            r"\bactivation_?(?:steer|add|patch)\w*",
            r"\brepe_(?:hook|dir|probe)\w*",
            r"\bcontrastive_activation\w*",
        ],
        "prose_aliases": [
            r"\brepresentation\s+engineering\b",
            r"\bactivation\s+(?:steering|addition|patching)\b",
            r"\bsteering\s+vector\b",
            r"\bZou\s+(?:et\s+al\.?\s+)?2023\b",
        ],
        "search_seeds": [
            "Representation Engineering RepE Zou 2023 Activation Addition steering vectors",
        ],
        "required_stripped_baseline": "Prompt-only conditioning or unsteered residual stream forward pass",
    },
    {
        "id": "conformal_prediction_ville_martingale",
        "canonical_name": "Conformal Prediction & Ville's Martingale / E-Process Testing",
        "citation": "Ville (1939); Vovk, Gammerman & Shafer (2005), Algorithmic Learning in a Random World; Ramdas et al. (2023), Game-Theoretic Statistics",
        "year": 2005,
        "domain": "uncertainty_quantification",
        "code_patterns": [
            r"\bconformal_(?:score|quantile|set|predict)\w*",
            r"\bville_?martingale\w*",
            r"\be_process\w*",
            r"\bnonconformity_score\w*",
        ],
        "prose_aliases": [
            r"\bconformal\s+prediction\b",
            r"\bVille(?:'s)?\s+(?:inequality|martingale)\b",
            r"\be[- ]process(?:es)?\b",
            r"\banytime[- ]valid\s+(?:inference|test|martingale)\b",
        ],
        "search_seeds": [
            "Conformal prediction Vovk 2005 Ville martingale e-process anytime valid Ramdas 2023",
        ],
        "required_stripped_baseline": "Fixed-sample quantile calibration or standard Bonferroni / p-value threshold",
    },
    {
        "id": "shapley_mobius_attribution",
        "canonical_name": "Shapley Value & Mobius Inversion Cooperative Attribution",
        "citation": "Shapley (1953), A Value for n-Person Games; Rota (1964), Mobius Functions; Lundberg & Lee (2017), SHAP (NeurIPS)",
        "year": 1953,
        "domain": "game_theory_explainability",
        "code_patterns": [
            r"\bshapley_?(?:val|value|attr|weight)\w*",
            r"\bmobius_?(?:invers|transform|coeff)\w*",
            r"\bkernel_shap\w*",
        ],
        "prose_aliases": [
            r"\bShapley\s+value\w*\b",
            r"\bM[oö]bius\s+inversion\b",
            r"\bSHAP\s+(?:attribution|values?)\b",
            r"\bHarsanyi\s+dividend\w*\b",
        ],
        "search_seeds": [
            "Shapley value Mobius inversion Harsanyi dividend SHAP Lundberg Lee 2017",
        ],
        "required_stripped_baseline": "Leave-one-out ablation or linear feature permutation importance",
    },
    {
        "id": "cellular_sheaf_laplacian",
        "canonical_name": "Cellular Sheaf Laplacian & Neural Sheaf Diffusion",
        "citation": "Curry (2014); Hansen & Ghrist (2019), Toward a spectral theory of cellular sheaves; Bodnar et al. (2022), Neural Sheaf Diffusion (NeurIPS)",
        "year": 2019,
        "domain": "algebraic_topology_gnn",
        "code_patterns": [
            r"\bsheaf_?(?:laplacian|diffus|coboundary|restrict)\w*",
            r"\bcellular_sheaf\w*",
            r"\bNeuralSheafDiffusion\b",
        ],
        "prose_aliases": [
            r"\bcellular\s+sheaf\s+(?:laplacian|diffusion|cohomology)?\b",
            r"\bneural\s+sheaf\s+diffusion\b",
            r"\bsheaf\s+laplacian\b",
            r"Hansen\s*(?:&|and)\s*Ghrist",
        ],
        "search_seeds": [
            "Cellular sheaf Laplacian Hansen Ghrist 2019 Neural Sheaf Diffusion Bodnar NeurIPS 2022",
        ],
        "required_stripped_baseline": "Standard undirected graph Laplacian / GCN message passing with identity restriction maps",
    },
    {
        "id": "gallager_ldpc_codes",
        "canonical_name": "Gallager Low-Density Parity-Check (LDPC) Codes & Belief Propagation",
        "citation": "Gallager (1962), Low-Density Parity-Check Codes, IRE Trans. Inf. Theory; MacKay (1999)",
        "year": 1962,
        "domain": "coding_theory",
        "code_patterns": [
            r"\bldpc_?(?:encode|decode|parity|check|matrix)\w*",
            r"\bgallager_?(?:code|decode|bp)\w*",
            r"\bmin_sum_bp\w*",
        ],
        "prose_aliases": [
            r"\bGallager\s+(?:LDPC|code)\b",
            r"\bLDPC\s+(?:code|decoding|parity[- ]check)\b",
            r"\blow[- ]density\s+parity[- ]check\b",
        ],
        "search_seeds": [
            "Gallager 1962 LDPC low-density parity-check codes belief propagation MacKay",
        ],
        "required_stripped_baseline": "Uncoded routing or simple single-bit parity / repetition code",
    },
    {
        "id": "equilibrium_propagation",
        "canonical_name": "Equilibrium Propagation / Energy-Based Contrastive Learning",
        "citation": "Scellier & Bengio (2017), Equilibrium Propagation: Bridging the Gap between Energy-Based Models and Backpropagation, Front. Comput. Neurosci.",
        "year": 2017,
        "domain": "biologically_inspired_learning",
        "code_patterns": [
            r"\bequilibrium_prop\w*",
            r"\beqprop_?\w*",
            r"\bnudged_phase\b.*\bfree_phase\b",
        ],
        "prose_aliases": [
            r"\bequilibrium\s+propagation\b",
            r"\bcontrastive\s+Hebbian\s+learning\b",
            r"Scellier\s*(?:&|and)\s*Bengio",
        ],
        "search_seeds": [
            "Equilibrium Propagation Scellier Bengio 2017 free phase nudged phase",
        ],
        "required_stripped_baseline": "Standard reverse-mode automatic differentiation (backpropagation) on the same energy network",
    },
    {
        "id": "predictive_coding_free_energy",
        "canonical_name": "Predictive Coding & Variational Free-Energy Minimization",
        "citation": "Rao & Ballard (1999), Nature Neurosci.; Friston (2005), Phil. Trans. R. Soc. B; Whittington & Bogacz (2017), Neural Comput.",
        "year": 1999,
        "domain": "computational_neuroscience_ml",
        "code_patterns": [
            r"\bpredictive_coding\w*",
            r"\bpred_err\w*.*precision_weight\w*",
            r"\bfree_energy_step\w*",
        ],
        "prose_aliases": [
            r"\bpredictive\s+coding\b",
            r"\bvariational\s+free[- ]energy\s+minimization\b",
            r"\bRao\s*(?:&|and)\s*Ballard\b",
            r"\bWhittington\s*(?:&|and)\s*Bogacz\b",
        ],
        "search_seeds": [
            "Predictive coding Rao Ballard 1999 variational free energy Whittington Bogacz 2017",
        ],
        "required_stripped_baseline": "Standard layered feedforward MLP trained with backpropagation and MSE loss",
    },
    {
        "id": "orthogonal_nullspace_projection",
        "canonical_name": "Null-Space Projection / Orthogonal Gradient Descent (OGD / AlphaEdit / ROME)",
        "citation": "Farajtabar et al. (2020), Orthogonal Gradient Descent (AISTATS); Meng et al. (2022), ROME/MEMIT; Fang et al. (2024), AlphaEdit",
        "year": 2020,
        "domain": "model_editing_continual_learning",
        "code_patterns": [
            r"\bnull_?space_(?:proj|update|consolidat|edit)\w*",
            r"\borthogonal_gradient_descent\w*",
            r"\balpha_?edit\w*",
            r"\bmemit_?update\w*",
        ],
        "prose_aliases": [
            r"\bnull[- ]space\s+(?:projection|consolidation|editing)\b",
            r"\borthogonal\s+gradient\s+descent\b",
            r"\bROME\s*/\s*MEMIT\b",
            r"\bAlphaEdit\b",
        ],
        "search_seeds": [
            "Null-space projection model editing AlphaEdit MEMIT ROME orthogonal gradient descent",
        ],
        "required_stripped_baseline": "Unconstrained rank-k least-squares weight edit without null-space projection",
    },
    {
        "id": "sharpness_aware_minimization",
        "canonical_name": "Sharpness-Aware Minimization (SAM) & Stochastic Weight Averaging (SWA)",
        "citation": "Izmailov et al. (2018), Averaging Weights Leads to Wider Optima (UAI); Foret et al. (2021), SAM (ICLR)",
        "year": 2021,
        "domain": "optimization_generalization",
        "code_patterns": [
            r"\bsam_?(?:step|optim|ascent|rho)\w*",
            r"\bAveragedModel\(",
            r"\bswa_(?:model|scheduler|update)\w*",
        ],
        "prose_aliases": [
            r"\bsharpness[- ]aware\s+minimization\b",
            r"\bstochastic\s+weight\s+averaging\b",
            r"Foret\s+(?:et\s+al\.?\s+)?2021",
        ],
        "search_seeds": [
            "Sharpness-Aware Minimization SAM Foret 2021 SWA Izmailov 2018",
        ],
        "required_stripped_baseline": "Standard AdamW/SGD at equal gradient-evaluation budget (2x steps)",
    },
    {
        "id": "flash_attention_tiled_online_softmax",
        "canonical_name": "Online Softmax & IO-Aware Tiled FlashAttention",
        "citation": "Milakov & Gimelshein (2018), Online normalizer calculation for softmax; Dao et al. (2022), FlashAttention (NeurIPS)",
        "year": 2022,
        "domain": "gpu_kernels_attention",
        "code_patterns": [
            r"\bflash_?attn\w*",
            r"\bonline_softmax\w*",
            r"scaled_dot_product_attention\(",
            r"\bm_new\s*=\s*tl\.maximum\(",
        ],
        "prose_aliases": [
            r"\bFlashAttention\b",
            r"\bonline\s+softmax\b",
            r"\bIO[- ]aware\s+tiled\s+attention\b",
            r"Dao\s+(?:et\s+al\.?\s+)?2022",
        ],
        "search_seeds": [
            "FlashAttention IO-aware tiled attention online softmax Dao 2022 Milakov Gimelshein",
        ],
        "required_stripped_baseline": "PyTorch native scaled_dot_product_attention / standard FlashAttention-2 kernel",
    },
    {
        "id": "state_space_hippo_mamba",
        "canonical_name": "Structured State-Space Models (HiPPO / S4 / Mamba Selective Scan)",
        "citation": "Gu et al. (2020) HiPPO; Gu, Goel & Re (2022) S4 (ICLR); Gu & Dao (2023) Mamba",
        "year": 2023,
        "domain": "sequence_modeling",
        "code_patterns": [
            r"\bselective_scan\w*",
            r"\bhippo_?(?:matrix|init|legs)\w*",
            r"\bmamba_?block\w*",
            r"\bs4d?_?(?:kernel|layer)\w*",
        ],
        "prose_aliases": [
            r"\bselective\s+state[- ]space\b",
            r"\bMamba\s+(?:SSM|block|scan)\b",
            r"\bHiPPO\s+(?:matrix|projection)\b",
            r"\bS4D?\s+state[- ]space\b",
        ],
        "search_seeds": [
            "Structured State Space Models S4 HiPPO Mamba selective scan Gu Dao 2023",
        ],
        "required_stripped_baseline": "Standard depthwise causal conv1d + linear recurrence or vanilla Transformer attention",
    },
    {
        "id": "gated_linear_unit_swiglu",
        "canonical_name": "Gated Linear Units (GLU / SwiGLU / GEGLU)",
        "citation": "Dauphin et al. (2017), Language Modeling with Gated Convolutional Networks (ICML); Shazeer (2020), GLU Variants Improve Transformer",
        "year": 2020,
        "domain": "neural_architectures",
        "code_patterns": [
            r"\bswiglu\w*",
            r"\bgeglu\w*",
            r"F\.silu\([^)]*\)\s*\*\s*\w+",
        ],
        "prose_aliases": [
            r"\bSwiGLU\b",
            r"\bGEGLU\b",
            r"\bgated\s+linear\s+unit\b",
            r"Shazeer\s+2020",
        ],
        "search_seeds": [
            "SwiGLU GLU variants improve Transformer Shazeer 2020 Dauphin 2017",
        ],
        "required_stripped_baseline": "Standard 2-layer ReLU/GELU FFN matched on parameter count",
    },
    {
        "id": "sparse_moe_routing",
        "canonical_name": "Sparsely-Gated Mixture of Experts (Top-K MoE & Load-Balancing Loss)",
        "citation": "Jacobs et al. (1991); Shazeer et al. (2017), Outrageously Large Neural Networks (ICLR); Fedus et al. (2022), Switch Transformers",
        "year": 2017,
        "domain": "conditional_computation",
        "code_patterns": [
            r"\bmoe_?(?:router|gate|layer|experts)\w*",
            r"\bload_balance_loss\w*",
            r"\brouter_logits\b.*torch\.topk\(",
        ],
        "prose_aliases": [
            r"\bmixture\s+of\s+experts\b",
            r"\btop[- ]k\s+(?:MoE\s+)?rout(?:er|ing)\b",
            r"\bSwitch\s+Transformer\b",
            r"\bauxiliary\s+load[- ]balancing\s+loss\b",
        ],
        "search_seeds": [
            "Sparsely gated Mixture of Experts Shazeer 2017 Switch Transformer Fedus 2022",
        ],
        "required_stripped_baseline": "Dense parameter-matched FFN or uniform random expert routing",
    },
    {
        "id": "se3_equivariant_frame_ipa",
        "canonical_name": "SE(3) / E(n) Equivariant Message Passing & Invariant Point Attention",
        "citation": "Thomas et al. (2018), Tensor Field Networks; Satorras et al. (2021), EGNN (ICML); Jumper et al. (2021), AlphaFold2 IPA (Nature)",
        "year": 2021,
        "domain": "geometric_deep_learning",
        "code_patterns": [
            r"\binvariant_point_attention\w*",
            r"\begnn_?(?:layer|block|update)\w*",
            r"\bse3_(?:frame|equivariant|transformer)\w*",
            r"\brigid_from_3_points\w*",
        ],
        "prose_aliases": [
            r"\bInvariant\s+Point\s+Attention\b",
            r"\bE\(n\)\s+equivariant\s+graph\s+neural\s+network\b",
            r"\bSE\(3\)[- ]equivariant\b",
            r"\bTensor\s+Field\s+Network\b",
        ],
        "search_seeds": [
            "SE(3) equivariant neural network EGNN Satorras 2021 Invariant Point Attention AlphaFold2",
        ],
        "required_stripped_baseline": "Standard pairwise distance invariant GNN / vanilla EGNN baseline",
    },
    {
        "id": "morse_lennard_jones_potential",
        "canonical_name": "Morse & Lennard-Jones Pairwise Interatomic Potentials",
        "citation": "Lennard-Jones (1924), Proc. R. Soc. Lond. A; Morse (1929), Diatomic Molecules According to the Wave Mechanics, Phys. Rev.",
        "year": 1929,
        "domain": "molecular_physics",
        "code_patterns": [
            r"\bmorse_?(?:potential|energy|loss)\w*",
            r"\blennard_jones\w*",
            r"\blj_(?:potential|energy|eps|sigma)\w*",
            r"\(\s*1(?:\.0)?\s*-\s*torch\.exp\(\s*-\s*\w+\s*\*\s*\(\s*r\s*-",
        ],
        "prose_aliases": [
            r"\bMorse\s+potential\b",
            r"\bLennard[- ]Jones\s+(?:potential|6-12|VDW)\b",
            r"\bsoft[- ]core\s+(?:VDW|Lennard[- ]Jones)\b",
        ],
        "search_seeds": [
            "Morse potential 1929 Lennard-Jones 1924 interatomic pairwise force field",
        ],
        "required_stripped_baseline": "Simple harmonic spring or quadratic steric clash hinge penalty",
    },
    {
        "id": "flow_matching_rectified_flow",
        "canonical_name": "Flow Matching / Rectified Flow Continuous Normalizing Flows",
        "citation": "Lipman et al. (2023), Flow Matching for Generative Modeling (ICLR); Liu, Gong & Liu (2023), Flow Straight and Fast (ICLR)",
        "year": 2023,
        "domain": "generative_modeling",
        "code_patterns": [
            r"\bflow_matching_?loss\w*",
            r"\brectified_flow\w*",
            r"\bvelocity_field\b.*x_1\s*-\s*x_0",
        ],
        "prose_aliases": [
            r"\bflow\s+matching\b",
            r"\brectified\s+flow\b",
            r"\bconditional\s+flow\s+matching\b",
            r"Lipman\s+(?:et\s+al\.?\s+)?2023",
        ],
        "search_seeds": [
            "Flow Matching generative modeling Lipman 2023 Rectified Flow Liu 2023 ICLR",
        ],
        "required_stripped_baseline": "Standard DDPM / linear-interpolant ODE velocity regression baseline",
    },
    {
        "id": "lyapunov_stability_control",
        "canonical_name": "Lyapunov Stability Functions & Control Barrier Functions (CBF)",
        "citation": "Lyapunov (1892), The General Problem of the Stability of Motion; Ames et al. (2019), Control Barrier Functions (ECC)",
        "year": 1892,
        "domain": "control_theory",
        "code_patterns": [
            r"\blyapunov_?(?:fn|loss|energy|field|barrier|stable)\w*",
            r"\bcontrol_barrier\w*",
            r"\bLyapunov\w*",
        ],
        "prose_aliases": [
            r"\bLyapunov\s+(?:function|stability|stable|intent|barrier)\b",
            r"\bcontrol\s+barrier\s+function\b",
            r"Ames\s+(?:et\s+al\.?\s+)?2019",
        ],
        "search_seeds": [
            "Lyapunov stability function 1892 Control Barrier Functions Ames 2019",
        ],
        "required_stripped_baseline": "Standard norm-clipped gradient projection or fixed cosine reward penalty",
    },
    {
        "id": "sparse_autoencoder_dictionary",
        "canonical_name": "Sparse Autoencoder / Overcomplete Dictionary Learning",
        "citation": "Olshausen & Field (1997), Vision Research; Bricken et al. (2023), Towards Monosemanticity",
        "year": 1997,
        "domain": "representation_learning",
        "code_patterns": [
            r"\bsparse_autoencoder\w*",
            r"\bsae_(?:encode|decode|loss|dict)\w*",
            r"\bdict_learning\w*",
        ],
        "prose_aliases": [
            r"\bsparse\s+autoencoder\b",
            r"\bovercomplete\s+dictionary\s+learning\b",
            r"\bmonosemantic\s+dictionary\b",
            r"Olshausen\s*(?:&|and)\s*Field",
        ],
        "search_seeds": [
            "Sparse autoencoder overcomplete dictionary learning Olshausen Field 1997",
        ],
        "required_stripped_baseline": "Standard PCA / dense autoencoder without L1 or Top-K sparsity penalty",
    },
    {
        "id": "variational_information_bottleneck",
        "canonical_name": "Variational Information Bottleneck (VIB) / Beta-VAE",
        "citation": "Tishby, Pereira & Bialek (2000); Alemi et al. (2017), Deep Variational Information Bottleneck (ICLR); Higgins et al. (2017), beta-VAE",
        "year": 2017,
        "domain": "information_theory_ml",
        "code_patterns": [
            r"\binformation_bottleneck\w*",
            r"\bkl_divergence\b.*\bbeta_vae\b",
            r"\bvib_loss\w*",
        ],
        "prose_aliases": [
            r"\bvariational\s+information\s+bottleneck\b",
            r"\bbeta[- ]VAE\b",
            r"\binformation\s+bottleneck\b",
            r"Alemi\s+(?:et\s+al\.?\s+)?2017",
        ],
        "search_seeds": [
            "Deep Variational Information Bottleneck Alemi 2017 beta-VAE Higgins Tishby",
        ],
        "required_stripped_baseline": "Deterministic bottleneck linear projection with L2 weight decay",
    },
    {
        "id": "hyperbolic_poincare_lorentz",
        "canonical_name": "Hyperbolic / Poincare Ball & Lorentz Manifold Embeddings",
        "citation": "Nickel & Kiela (2017), Poincare Embeddings (NeurIPS); Nickel & Kiela (2018), Lorentz Model (ICML)",
        "year": 2017,
        "domain": "non_euclidean_geometry",
        "code_patterns": [
            r"\bpoincare_?(?:ball|dist|embed|exp_map)\w*",
            r"\blorentz_?(?:dist|manifold|inner|embed)\w*",
            r"\bmobius_add\w*",
        ],
        "prose_aliases": [
            r"\bPoincar[eé]\s+(?:ball|disk|embedding)\b",
            r"\bLorentz\s+(?:manifold|hyperboloid)\s+embedding\b",
            r"\bhyperbolic\s+(?:embedding|attention|geometry)\b",
            r"Nickel\s*(?:&|and)\s*Kiela",
        ],
        "search_seeds": [
            "Poincare Embeddings Lorentz Model hyperbolic geometry Nickel Kiela 2017 2018",
        ],
        "required_stripped_baseline": "Euclidean embedding space of matched dimension with cosine distance",
    },
]

# ---------------------------------------------------------------------------
# Pseudo-Neuro Rebranding & Era/Hype Inflation Registries
# Flagged whenever used WITHOUT citing the exact mathematical primitive AND
# WITHOUT a stripped-baseline ablation receipt.
# ---------------------------------------------------------------------------

PSEUDO_NEURO_REBRAND_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "pseudo_neuro_dolphin_usws",
        "label": "Dolphin Sleep / USWS Metaphor",
        "patterns": [
            r"(?i)\bdolphin[- ]?(?:style\s+)?(?:usws|sleep|consolidation)\b",
            r"(?i)\bunihemispheric\s+slow[- ]wave\s+sleep\b",
            r"(?i)\bslow[- ]wave\s+sleep\s+(?:consolidation|replay|training|continual)\b",
            r"(?<![a-z])USWS(?![a-z])",
        ],
        "typical_underlying_math": "Offline experience replay + shadow weight copy + atomic checkpoint swap (Hinton et al. 1995; Schaul et al. 2015)",
        "why_flagged": "Rebrands standard offline replay / shadow-weight updating as unihemispheric dolphin sleep.",
    },
    {
        "id": "pseudo_neuro_swr",
        "label": "Sharp-Wave Ripple (SWR) Metaphor",
        "patterns": [
            r"(?i)\bsharp[- ]wave\s+ripples?\b",
            r"(?i)\bhippocampal\s+(?:replay|replayer|buffer|indexing)\b",
            r"(?<![a-z])SWR(?=(?:[_\s-]*(?:replay|replayer|priority|buffer|consolidat|sleep|phase|wave)|\b))",
        ],
        "typical_underlying_math": "Prioritized Experience Replay (Schaul et al. 2015) with surprise/loss priority queue",
        "why_flagged": "Rebrands prioritized experience replay as hippocampal sharp-wave ripples.",
    },
    {
        "id": "pseudo_neuro_shy",
        "label": "Synaptic Homeostasis (SHY) Metaphor",
        "patterns": [
            r"(?i)\bsynaptic\s+homeostasis\b",
            r"(?i)\bsynaptic\s+(?:downscaling|renormalization|pruning\s+sleep)\b",
            r"(?<![a-z])SHY(?=(?:[A-Z_]|(?:\s+(?:consolidat|woodbury|homeostasis|downscal|sleep|prun|regulariz))|\b))",
        ],
        "typical_underlying_math": "Weight decay / norm rescaling / Woodbury low-rank least-squares or EWC consolidation",
        "why_flagged": "Rebrands weight decay, norm rescaling, or low-rank least-squares updates as synaptic homeostasis.",
    },
    {
        "id": "pseudo_neuro_corpus_callosum",
        "label": "Corpus Callosum / Bicameral Brain Metaphor",
        "patterns": [
            r"(?i)\bcorpus\s+callosum\b",
            r"(?i)\bbicameral\s+(?:module|architecture|network|transformer|bridge|brain|head)\b",
            r"(?i)\b(?:inter)?hemispheric\s+(?:bridge|gating|router|coupling)\b",
        ],
        "typical_underlying_math": "Dual-branch residual network / cross-attention bridge / two-stream MoE",
        "why_flagged": "Rebrands a two-branch parallel residual block or cross-attention adapter as a corpus callosum / bicameral brain.",
    },
    {
        "id": "pseudo_neuro_neurotransmitters",
        "label": "Neurotransmitter (Dopamine / Norepinephrine / Acetylcholine) Metaphor",
        "patterns": [
            r"(?i)\bdopamine\b",
            r"(?i)\bnorepinephrine\b",
            r"(?i)\bacetylcholine\b",
            r"(?i)\bserotonin\b",
            r"(?i)\bneuromodulat(?:or|ory)\s+(?:wave|gate|controller|gain|signal)\b",
        ],
        "typical_underlying_math": "Scalar learning-rate schedule, entropy/temperature controller, or TD-error / gradient-norm gating",
        "why_flagged": "Rebrands scalar learning-rate/temperature/gain schedules as biological neurotransmitters.",
    },
    {
        "id": "pseudo_neuro_rem_dreaming",
        "label": "REM Dreaming Metaphor",
        "patterns": [
            r"(?i)\bREM\s+(?:dream(?:ing|er)?|sleep|consolidation|replay|phase)\b",
            r"(?i)\bdream(?:ing)?\s+(?:consolidation|replay|rehearsal|buffer)\b",
            r"(?<![a-z])REMDream\w*",
        ],
        "typical_underlying_math": "Offline synthetic/perturbed rollout augmentation or verifier-filtered self-play (Dyna / Wake-Sleep)",
        "why_flagged": "Rebrands offline rollout augmentation or self-play filtering as REM dreaming.",
    },
    {
        "id": "pseudo_neuro_cortical_column",
        "label": "Cortical Column / Microcircuit Metaphor",
        "patterns": [
            r"(?i)\bcortical\s+columns?\b",
            r"(?i)\bneocortical\s+(?:column|microcircuit|layer|module)\b",
            r"(?i)\bdendritic\s+(?:compartment|spine|gating)\b",
            r"(?i)\bmemory\s+engrams?\b",
        ],
        "typical_underlying_math": "Grouped MLP / multi-head residual block / associative key-value lookup",
        "why_flagged": "Rebrands standard grouped projections or residual MLP blocks as cortical columns or engrams.",
    },
    {
        "id": "pseudo_neuro_consciousness",
        "label": "Consciousness / Qualia Metaphor",
        "patterns": [
            r"(?i)\bconsciousness\b",
            r"(?i)\bqualia\b",
            r"(?i)\bsentien(?:ce|t)\s+(?:layer|loop|module|architecture|attention)\b",
            r"(?i)\bcognitive\s+resonance\b",
        ],
        "typical_underlying_math": "Global workspace cross-attention or recurrent state broadcast",
        "why_flagged": "Uses unfalsifiable consciousness/qualia terminology for standard neural broadcast or attention operations.",
    },
]

ERA_HYPE_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "era_future_year",
        "label": "Futuristic Era Inflation (e.g. 2080 AD / 2200 AD)",
        "category": "era_inflation",
        "patterns": [
            r"(?i)\b20[6-9]\d\s*AD\b",
            r"(?i)\b2[1-9]\d{2}\s*AD\b",
            r"(?i)\b2[2-9](?:nd|rd|th)[- ]century\b",
            r"(?i)\bpost[- ]autograd(?:[- ]2\d{3})?\b",
            r"(?i)\bPost[- ]Loop\s+Gen(?:eration)?(?:[- ]\d+)?\b",
        ],
        "weight": 1.5,
    },
    {
        "id": "hype_paradigm_shift",
        "label": "Paradigm Shift Inflation",
        "category": "grandiose_claim",
        "patterns": [
            r"(?i)\bparadigm[- ]shift(?:ing)?\b",
            r"(?i)\bgame[- ]chang(?:er|ing)\b",
            r"(?i)\bground[- ]?breaking\b",
        ],
        "weight": 1.0,
    },
    {
        "id": "hype_first_ever",
        "label": "Unverified First-Ever / Never-Done Claim",
        "category": "unverified_priority",
        "patterns": [
            r"(?i)\bfirst[- ]ever\b",
            r"(?i)\bfirst[- ]of[- ]its[- ]kind\b",
            r"(?i)\bnever\s+(?:been\s+)?(?:done|tried|seen|published)\b",
            r"(?i)\bbeyond\s+(?:the\s+)?(?:published\s+)?literature\b",
            r"(?i)\b(?:our|my)\s+(?:own\s+)?(?:invention|discovery)\b",
        ],
        "weight": 1.25,
    },
    {
        "id": "hype_breakthrough",
        "label": "Unbacked Breakthrough / Revolutionary Claim",
        "category": "grandiose_claim",
        "patterns": [
            r"(?i)\bbreakthrough\b",
            r"(?i)\brevolutionar(?:y|izes?)\b",
            r"(?i)\b(?:genuinely|truly|radically)\s+novel\b",
            r"(?i)\bunprecedented\b",
        ],
        "weight": 1.0,
    },
    {
        "id": "hype_quantum_inspired",
        "label": "Quantum-Inspired Cargo-Cult Framing",
        "category": "physics_hype",
        "patterns": [
            r"(?i)\bquantum[- ]inspired\b",
            r"(?i)\bquantum[- ]grade\b",
            r"(?i)\bquantum[- ]like\s+(?:attention|tunneling|entanglement|interference)\b",
        ],
        "weight": 1.25,
    },
]


@lru_cache(maxsize=1)
def _compiled_registry() -> List[Tuple[Dict[str, Any], List[Pattern[str]], List[Pattern[str]]]]:
    compiled = []
    for entry in TEXTBOOK_PRIMITIVES:
        c_pats = [re.compile(p) for p in entry.get("code_patterns", ())]
        p_pats = [re.compile(p, re.IGNORECASE) for p in entry.get("prose_aliases", ())]
        compiled.append((entry, c_pats, p_pats))
    return compiled


@lru_cache(maxsize=1)
def _compiled_pseudo_neuro() -> List[Tuple[Dict[str, Any], List[Pattern[str]]]]:
    return [
        (entry, [re.compile(p) for p in entry.get("patterns", ())])
        for entry in PSEUDO_NEURO_REBRAND_PATTERNS
    ]


@lru_cache(maxsize=1)
def _compiled_era_hype() -> List[Tuple[Dict[str, Any], List[Pattern[str]]]]:
    return [
        (entry, [re.compile(p) for p in entry.get("patterns", ())])
        for entry in ERA_HYPE_PATTERNS
    ]


def _snippet(haystack: str, m: re.Match[str], radius: int = 45) -> str:
    s = max(0, m.start() - radius)
    e = min(len(haystack), m.end() + radius)
    return haystack[s:e].replace("\n", " ").strip()


def match_pseudo_neuro_rebrands(text: str, code: str = "") -> List[Dict[str, Any]]:
    """Detect cargo-cult neuroscience/biology rebranding terminology in prose or code."""
    haystack = (text or "") if (not code or code == text) else f"{text or ''}\n{code}"
    if not haystack:
        return []
    matches: List[Dict[str, Any]] = []
    for entry, pats in _compiled_pseudo_neuro():
        hits: List[Dict[str, Any]] = []
        seen_spans: set[tuple[int, int]] = set()
        for pat in pats:
            for m in pat.finditer(haystack):
                span = (m.start(), m.end())
                if span in seen_spans:
                    continue
                seen_spans.add(span)
                line_no = haystack[: m.start()].count("\n") + 1
                hits.append({
                    "phrase": m.group(0),
                    "line": line_no,
                    "snippet": _snippet(haystack, m),
                })
        if hits:
            matches.append({
                "id": entry["id"],
                "label": entry["label"],
                "typical_underlying_math": entry["typical_underlying_math"],
                "why_flagged": entry["why_flagged"],
                "n_matches": len(hits),
                "phrases": sorted({h["phrase"] for h in hits}),
                "hits": hits[:8],
            })
    return matches


def match_era_hype(text: str, code: str = "") -> List[Dict[str, Any]]:
    """Detect futuristic era inflation and grandiose unbacked novelty claims."""
    haystack = (text or "") if (not code or code == text) else f"{text or ''}\n{code}"
    if not haystack:
        return []
    matches: List[Dict[str, Any]] = []
    for entry, pats in _compiled_era_hype():
        hits: List[Dict[str, Any]] = []
        seen_spans: set[tuple[int, int]] = set()
        for pat in pats:
            for m in pat.finditer(haystack):
                span = (m.start(), m.end())
                if span in seen_spans:
                    continue
                seen_spans.add(span)
                line_no = haystack[: m.start()].count("\n") + 1
                hits.append({
                    "phrase": m.group(0),
                    "line": line_no,
                    "snippet": _snippet(haystack, m),
                })
        if hits:
            matches.append({
                "id": entry["id"],
                "label": entry["label"],
                "category": entry["category"],
                "weight": float(entry.get("weight", 1.0)),
                "n_matches": len(hits),
                "phrases": sorted({h["phrase"] for h in hits}),
                "hits": hits[:8],
            })
    return matches


def match_textbook_primitives(text: str, code: str = "") -> List[Dict[str, Any]]:
    """Match textbook primitives in `text` (prose/docstrings) and `code` (Python/kernel code).

    Returns a deduplicated list of matched registry entries enriched with
    `matched_via` (`["code", "prose"]`), `reasons`, and `snippets`.
    """
    prose_haystack = text or ""
    code_haystack = code if code else prose_haystack
    combined_prose = (
        prose_haystack
        if (not code or code == prose_haystack)
        else f"{prose_haystack}\n{code}"
    )

    matches: List[Dict[str, Any]] = []
    for entry, c_pats, p_pats in _compiled_registry():
        reasons: List[Dict[str, str]] = []
        via: List[str] = []

        for pat in c_pats:
            m = pat.search(code_haystack)
            if m:
                if "code" not in via:
                    via.append("code")
                reasons.append({
                    "source": "code",
                    "pattern": pat.pattern,
                    "match": m.group(0),
                    "snippet": _snippet(code_haystack, m),
                })

        for pat in p_pats:
            m = pat.search(combined_prose)
            if m:
                if "prose" not in via:
                    via.append("prose")
                reasons.append({
                    "source": "prose",
                    "pattern": pat.pattern,
                    "match": m.group(0),
                    "snippet": _snippet(combined_prose, m),
                })

        if reasons:
            matches.append({
                "id": entry["id"],
                "canonical_name": entry["canonical_name"],
                "citation": entry["citation"],
                "year": entry["year"],
                "domain": entry["domain"],
                "search_seeds": list(entry["search_seeds"]),
                "required_stripped_baseline": entry["required_stripped_baseline"],
                "matched_via": via,
                "n_matches": len(reasons),
                "reasons": reasons[:6],
            })
    return matches
